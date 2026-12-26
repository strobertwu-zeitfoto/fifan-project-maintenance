"""Bounded process entry point for parsing untrusted project documents."""
from __future__ import annotations

from contextlib import ExitStack
import importlib
import json
import sys
import time
from pathlib import Path

from .models import Context, FileRecord, FindingLimit, set_finding_budget

RESULT_LIMIT = 6 * 1024 * 1024
PAIRED_RESULT_LIMIT = 2 * RESULT_LIMIT + 1024

MODULES = {name: "fifan_maintenance.checks." + name for name in ["documents", "links", "configs", "dependencies", "repository", "assets", "evidence", "scripts"]}
MODULES["doc_contracts"] = "fifan_maintenance.checks.doc_contracts"
MODULES["unity"] = "fifan_maintenance.adapters.unity"


def _check(context, name, limit):
    module = importlib.import_module(MODULES[name])
    budget = set_finding_budget(limit)
    context.observations = {}
    exhausted = False
    try:
        findings = module.run(context)
    except FindingLimit:
        findings = budget["items"]
        exhausted = True
    status = "Unknown" if exhausted else "Failed" if any(f.status == "Failed" for f in findings) else "Unknown" if any(f.status in {"Unknown", "Blocked"} for f in findings) else "Not run" if findings and all(f.status == "Not run" for f in findings) else "Passed"
    return {"findings": [f.to_dict() for f in budget["items"]], "total": budget["count"], "counts": budget["counts"], "status": status, "has_failures": budget["has_failures"], "generation_limited": exhausted, "observations": context.observations}


def _usage(context):
    return {"read_bytes": context._read_total - context._prefetched_bytes,
            "primary_bytes": context._primary_bytes - context._prefetched_bytes,
            "reference_bytes": context._reference_bytes}


def _result(context, name, limit, *, grouped=False, policy=None, state=None):
    started = time.monotonic()
    try:
        output = {**_check(context, name, limit), **_usage(context)}
        output["reference_targets"] = sorted(context._reference_targets)[:20000]
        if policy is not None:
            output["physical_io"] = {"new_files": sorted(policy.files.difference(state["files"])),
                                     "bytes": policy.read_bytes - state["read_bytes"]}
        if grouped:
            output["seconds"] = round(time.monotonic() - started, 6)
        encoded = json.dumps(output, ensure_ascii=True)
        if len(encoded) > RESULT_LIMIT:
            raise ValueError("serialized finding budget exhausted")
        return encoded
    except Exception as error:
        if policy is not None:
            raise  # Candidate comparison fails closed when output is incomplete.
        return json.dumps({"error": type(error).__name__, **_usage(context)})


def main():
    try:
        names = sys.argv[1].split(",")
        grouped = len(names) > 1
        if (any(name not in MODULES for name in names)
                or grouped and (len(names) != 2 or set(names) != {"documents", "links"})):
            raise ValueError("unsupported check")
        payload = json.loads(sys.stdin.buffer.read(16 * 1024 * 1024 + 1))
        config = payload["config"]
        if grouped and ("read_policy" in payload or "_task" in config or "_overlay" in config):
            raise ValueError("grouped check requires ordinary disk scope")
        context = Context(Path(payload["root"]), {p: FileRecord(**r) for p, r in payload["files"].items()},
                          config, payload["inventory"], markdown_prefetch=payload.get("markdown_prefetch") if grouped else None)
        limit = config["max_findings"]
        with ExitStack() as stack:
            policy = state = None
            if "read_policy" in payload:
                from .preview_policy import preview_read_scope
                state = payload["read_policy"]
                policy_config = {k: v for k, v in config.items() if k != "_overlay"}
                policy = stack.enter_context(preview_read_scope(context.root, policy_config))
                policy.resume_worker(state)
            if grouped:
                for name in names:
                    # Independent plain-disk checks each retain their existing allowance.
                    context._read_total = context._primary_bytes = context._reference_bytes = 0
                    context._prefetched_bytes = 0
                    context._reference_targets.clear()
                    # Each complete line survives a timeout in the following check.
                    print(name, _result(context, name, limit, grouped=True), sep="\t", flush=True)
            else:
                print(_result(context, names[0], limit, policy=policy, state=state))
    except Exception as error:
        print(json.dumps({"error": type(error).__name__}))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
