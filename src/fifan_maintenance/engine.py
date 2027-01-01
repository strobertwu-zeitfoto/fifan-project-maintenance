from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .inventory import collect, file_coverage
from .models import Context, Finding, FindingLimit, finding_budget
from .project import fingerprint, identity, load_config, pinned_project
from .worker import MODULES, PAIRED_RESULT_LIMIT
from .reporting import redacted
from .process import run_bounded


def run(project, *, inventory=False, checks=None, max_seconds=None, files=None, task_profile=None, reference_bodies=None, historical_roots=None, preflight=False, overlay=None):
    with pinned_project(project) as root:
        config = load_config(root)
        from .scope import task_config, preflight as preview_scope
        config = task_config(root, config, files=files, profile=task_profile, reference_bodies=reference_bodies, historical_roots=historical_roots, checks=checks, max_seconds=max_seconds)
        if preflight:
            report_binding(root, config, inventory=inventory, checks=checks)
            return preview_scope(root, config)
        return run_configured(root, config, inventory=inventory, checks=checks, overlay=overlay)


def report_binding(root, config, *, inventory, checks):
    from .scope import binding
    default_checks = [name for name in MODULES if name != "doc_contracts" or config.get("documentation_contracts")]
    selected = checks if checks is not None else (config.get("_task", {}).get("checks") or default_checks)
    if not isinstance(selected, list) or any(not isinstance(name, str) or name not in MODULES for name in selected):
        raise ValueError("unsupported checks")
    hash_config = dict(config)
    if "_task" in config:
        hash_config["_task"] = {key: value for key, value in config["_task"].items() if key != "checks"}
    return {"schema_version": 1, "tool_version": __version__, "root": str(root),
            "checks": selected, "mode": "inventory" if inventory else "check",
            "config_sha256": fingerprint(hash_config), **binding(config),
            "historical_sources": config.get("historical_sources", []), "anchor_encoding": "sha256"}


def _paired_results(stdout, names):
    results = {}
    for name, line in zip(names, stdout.split(b"\n", len(names))[:-1]):
        label, _, payload = line.partition(b"\t")
        if label != name.encode("ascii"):
            break
        try:
            data = json.loads(payload)
        except ValueError:
            break
        if not isinstance(data, dict) or "read_bytes" not in data:
            break
        results[name] = data
    return {name: results.get(name, {"error": "worker_incomplete"}) for name in names}


def run_configured(root, config, *, inventory=False, checks=None, overlay=None, read_policy=None):
    """Inspect using the already-bound configuration, including during plan comparison."""
    from .scope import binding, historical_metadata
    fields = report_binding(root, config, inventory=inventory, checks=checks)
    selected = fields["checks"]
    config = dict(config)
    if overlay is not None:
        import base64
        config["_overlay"] = {p: base64.b64encode(data).decode("ascii") if data is not None else None for p, data in overlay.items()}
    started = read_policy.started if read_policy else time.monotonic()
    inventory_config = {**config, "max_seconds": read_policy.remaining_seconds()} if read_policy else config
    markdown_pair = {"documents", "links"}
    paired = (read_policy is None and not config.get("_task") and overlay is None
              and sum(name in markdown_pair for name in selected) == 2
              and any(set(selected[i:i + 2]) == markdown_pair for i in range(len(selected) - 1)))
    ctx = Context(root, {}, inventory_config, inventory, markdown_prefetch={} if paired else None)
    worker_read_bytes = 0
    reference_read_bytes = 0
    reference_targets = set()
    anchors = {}
    coverage_domains = {}
    stage_seconds = {}
    inventory_limited = False
    with finding_budget(config["max_findings"]) as budget:
        try:
            findings = collect(ctx)
        except FindingLimit:
            findings = list(budget["items"])
            inventory_limited = True
    coverage = [{"check": "inventory", "status": "Unknown" if inventory_limited or any(f.status in {"Unknown", "Blocked", "Not run"} for f in findings) else "Passed", "total": budget["count"], "generation_limited": inventory_limited, "scope": "selected file metadata and bounded hashes"}]
    complete_counts = dict(budget["counts"])
    total_findings = budget["count"]
    has_failures = False
    if inventory_limited:
        findings.append(Finding("inventory", "generation_limit", "盘点问题生成预算耗尽；未检查部分Unknown", status="Unknown"))
        complete_counts["inventory/generation_limit"] = 1
        total_findings += 1
    historical = historical_metadata(ctx, max_seconds=max(0, config["max_seconds"] - (time.monotonic() - started)))
    stage_seconds["inventory"] = round(time.monotonic() - started, 6)
    worker_input = {"root": str(root), "files": {p: asdict(r) for p, r in ctx.files.items()}, "config": config, "inventory": inventory}
    base_payload = json.dumps(worker_input).encode() if not (read_policy or config.get("_task")) else None
    env = {k: v for k, v in os.environ.items() if k in {"PATH", "SYSTEMROOT", "TMPDIR", "TEMP", "LANG", "LC_ALL"}}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if os.name == "nt":
        env["PYTHONUTF8"] = "1"
    queued_results = {}
    task_usage_unknown = False
    for index, name in enumerate(selected):
        pair = selected[index:index + 2] if paired and set(selected[index:index + 2]) == markdown_pair else ()
        check_started = time.monotonic()
        remaining = config["max_seconds"] - (time.monotonic() - started)
        if task_usage_unknown:
            findings.append(Finding(name, "read_budget_unknown", "前项读取用量未知，无法安全分配剩余预算", status="Not run"))
            total_findings += 1
            complete_counts[name + "/read_budget_unknown"] = 1
            coverage.append({"check": name, "status": "Not run", "total": 0})
            continue
        if remaining <= 0 and name not in queued_results:
            findings.append(Finding(name, "time_budget", "本轮时间预算耗尽，未执行此项", status="Not run"))
            total_findings += 1
            complete_counts[name + "/time_budget"] = 1
            coverage.append({"check": name, "status": "Not run", "total": 0})
            continue
        worker_in_flight = False
        try:
            if config.get("_task"):
                remaining_bytes = config["max_total_bytes"] - ctx._read_total - worker_read_bytes
                if remaining_bytes <= 0:
                    raise ValueError("task total read budget exhausted")
                worker_config = {**config, "max_total_bytes": remaining_bytes}
                worker_input["config"] = worker_config
            if read_policy:
                worker_input["read_policy"] = read_policy.worker_state()
            if name in queued_results:
                data = queued_results.pop(name)
            else:
                if pair:
                    group_input = {**worker_input, "markdown_prefetch": ctx.markdown_prefetch}
                    payload = json.dumps(group_input).encode()
                    # Fall back to independent reads if the bounded worker transport would reject the group.
                    if len(payload) > 16 * 1024 * 1024:
                        pair = ()
                if not pair:
                    payload = base_payload or json.dumps(worker_input).encode()
                worker_in_flight = True
                command = ",".join(pair) if pair else name
                limit = PAIRED_RESULT_LIMIT if pair else 8 * 1024 * 1024
                try:
                    result = run_bounded([sys.executable, "-m", "fifan_maintenance.worker", command],
                                         input=payload, timeout=min(remaining, 30 if pair else 15), env=env,
                                         cwd=str(Path(__file__).resolve().parents[2]),
                                         **({"output_limit": limit} if pair else {}))
                    stdout = result.stdout
                except subprocess.TimeoutExpired as error:
                    if not pair:
                        raise
                    stdout = error.stdout or b""
                if len(stdout) > limit:
                    raise ValueError("oversized check output")
                if pair:
                    queued_results = _paired_results(stdout, pair)
                    data = queued_results.pop(name)
                else:
                    data = json.loads(stdout)
                    if result.returncode or not isinstance(data, dict):
                        raise ValueError("check worker failed")
            used = data.get("read_bytes")
            if config.get("_task") and (type(used) is not int or not 0 <= used <= remaining_bytes):
                raise ValueError("task worker usage unavailable")
            if read_policy:
                read_policy.accept_worker_usage(data["physical_io"])
            worker_read_bytes += used or 0
            reference_read_bytes += data.get("reference_bytes", 0)
            worker_in_flight = False
            if "error" in data:
                raise ValueError("check worker failed")
            reference_targets.update(data.get("reference_targets", []))
            anchors.update(data.get("observations", {}).get("anchors", {}))
            coverage_domains.update(data.get("observations", {}).get("coverage_domains", {}))
            stage_seconds[name] = data.get("seconds", round(time.monotonic() - check_started, 6))
            items = [Finding(**f) for f in data["findings"]]
            findings.extend(items)
            state = data["status"]
            total_findings += data["total"]
            has_failures = has_failures or data["has_failures"]
            for key, value in data["counts"].items():
                complete_counts[key] = complete_counts.get(key, 0) + value
            coverage.append({"check": name, "status": state, "total": data["total"], "generation_limited": data.get("generation_limited", False), "scope": "selected files and declared references only"})
            if data.get("generation_limited"):
                findings.append(Finding(name, "generation_limit", "问题生成预算耗尽；计数仅含已生成部分，未检查部分Unknown", status="Unknown"))
                complete_counts[name + "/generation_limit"] = 1
                total_findings += 1
            if data["total"] > len(items):
                findings.append(Finding(name, "findings_limited", "报告仅展示部分问题；完整数量见coverage", status="Unknown", evidence={"total": data["total"]}))
                complete_counts[name + "/findings_limited"] = 1
                total_findings += 1
        except (subprocess.TimeoutExpired, OSError, ValueError, TypeError, KeyError) as error:
            if pair and worker_in_flight:
                queued_results[pair[1]] = {"error": "worker_incomplete"}
            if read_policy and worker_in_flight:
                # On a crash/timeout the consumed bytes are unknown. Stop before
                # issuing another worker the same remaining allowance.
                from .diagnostics import DiagnosticError
                raise DiagnosticError("WORKER_USAGE_UNKNOWN", "candidate worker usage unavailable") from error
            if config.get("_task") and worker_in_flight:
                task_usage_unknown = True
            findings.append(Finding(name, "worker_incomplete", "检查未完成：" + type(error).__name__, status="Unknown"))
            total_findings += 1
            complete_counts[name + "/worker_incomplete"] = 1
            coverage.append({"check": name, "status": "Unknown", "total": 0})
    limit = config["max_findings"]
    findings.sort(key=lambda f: ({"error": 0, "warning": 1, "info": 2}.get(f.severity, 1), {"Failed": 0, "Blocked": 1, "Unknown": 2, "Not run": 3}.get(f.status, 4), f.check, f.path, f.line or 0, f.code))
    files = {p: asdict(r) for p, r in ctx.files.items()}
    for name in selected:
        if name == 'links':
            for domain in ('local_targets', 'local_anchors', 'external'):
                coverage_domains.setdefault(domain, {'status': 'Unknown', 'complete': False, 'checked': 0, 'unknown_reasons': ['WORKER_INCOMPLETE'], 'scope': binding(config)['scope']})
        elif name == 'documents':
            item = next((entry for entry in coverage if entry['check'] == name), {})
            coverage_domains['document_hints'] = {'status': item.get('status', 'Unknown'), 'complete': item.get('status') in ('Passed', 'Failed') and not item.get('generation_limited', False), 'checked': len(files), 'unknown_reasons': [] if item.get('status') in ('Passed', 'Failed') else ['DOCUMENT_HINTS_REQUIRE_REVIEW'], 'scope': binding(config)['scope']}
    file_scope = file_coverage(ctx, inventory_limited)
    if not file_scope['enumeration_complete']:
        for name in ('local_targets', 'local_anchors', 'external', 'document_hints'):
            domain = coverage_domains.get(name)
            if domain is not None:
                domain['complete'] = False
                if domain['status'] != 'Failed':
                    domain['status'] = 'Unknown'
                domain['unknown_reasons'].append('SOURCE_ENUMERATION_INCOMPLETE')
    coverage_domains['historical_metadata'] = {'status': historical['status'], 'complete': historical.get('complete', historical['status'] == 'Passed'), 'checked': historical['file_count'], 'unknown_reasons': [] if historical['status'] == 'Passed' else ['HISTORICAL_METADATA_INCOMPLETE'], 'scope': {'historical_roots': binding(config)['scope']['historical_roots']}}
    return {**fields, "identity": identity(root), "historical_metadata": historical, "coverage_domains": coverage_domains, "domain_contract_version": 1, "goal": config.get("_task", {}).get("goal"), "anchors": anchors, "candidate": "Preview" if overlay is not None else "Disk", "metrics": {"inventory_read_bytes": ctx._read_total, "worker_read_bytes": worker_read_bytes, "reference_body_bytes": reference_read_bytes, "reference_target_count": len(reference_targets), "hashed_bytes": sum(r.size for r in ctx.files.values() if r.sha256), "stage_seconds": stage_seconds, "model_usage": "Unknown", "reused_check_results": 0}, "file_coverage": file_scope, "file_count": len(files), "file_bytes": sum(f.size for f in ctx.files.values()), "elapsed_seconds": round(time.monotonic() - started, 3), "coverage": coverage, "finding_counts": complete_counts, "finding_total": total_findings, "has_failures": has_failures, "findings": [f.to_dict() for f in findings[:limit]], "findings_truncated": total_findings > min(len(findings), limit), "files": files, "model_calls": 0, "semantic_acceptance": "Not run"}


def issue_key(finding):
    from .comparison import issue_identity
    return issue_identity(finding)


def compare_state(report, previous):
    """Compatibility wrapper over the same stable, coverage-aware comparison."""
    from .comparison import compare_reports
    if not isinstance(previous, dict):
        return {"baseline": "new", "changed_files": report["file_count"], "new_findings": len(report["findings"]), "resolved_findings": None}
    result = compare_reports(previous, report)
    old, new = previous.get("files", {}), report.get("files", {})
    growth = [{"path": path, "before_bytes": old[path]["size"], "after_bytes": new[path]["size"], "growth_bytes": new[path]["size"] - old[path]["size"]}
              for path in old.keys() & new.keys() if new[path]["size"] > old[path]["size"]]
    growth.sort(key=lambda item: (-item["growth_bytes"], item["path"]))
    return {"baseline": "matched" if result["compatible"] else "new", "changed_files": result["changed_files"],
            "growth": growth[:20], "growth_total_files": len(growth),
            "new_findings": result.get("observed_counts", {}).get("new"),
            "resolved_findings": result["counts"]["resolved"] if result.get("complete") else None,
            "status": result["status"], "no_new_issues": result["no_new_issues"], "reasons": result.get("reasons", []),
            "method": "bounded mechanical recheck; stable multiset identity independent of line numbers"}
