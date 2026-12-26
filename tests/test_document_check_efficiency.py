import json
import os
import sys
from subprocess import TimeoutExpired

import pytest

from fifan_maintenance import engine


def _fixture(root):
    (root / "a.md").write_text("# A\n\n[B](b.md#b)\n")
    (root / "b.md").write_text("# B\n\nA " + "long paragraph " * 100)
    (root / "broken.md").write_text("[missing](missing.md)\n")


@pytest.mark.parametrize("checks", [["links", "documents"], ["documents", "links"]])
def test_grouped_document_checks_keep_findings_with_one_body_read(tmp_path, checks):
    _fixture(tmp_path)
    separate = [engine.run(tmp_path, checks=[check]) for check in checks]
    result = engine.run(tmp_path, checks=checks)
    assert result["metrics"]["inventory_read_bytes"] == result["file_bytes"]
    assert result["metrics"]["worker_read_bytes"] == 0
    assert result["finding_total"] == sum(report["finding_total"] for report in separate)
    assert {f["code"] for f in result["findings"]} == {"missing-target", "long-paragraph"}
    for index, report in enumerate(separate):
        assert [f for f in result["findings"] if f["check"] == checks[index]] == report["findings"]
    assert result["has_failures"]


def test_shared_document_is_reread_after_inventory_drift(tmp_path, monkeypatch):
    _fixture(tmp_path)
    worker = engine.run_bounded
    def after_inventory(command, **kwargs):
        (tmp_path / "b.md").write_text("# Renamed\n")
        return worker(command, **kwargs)
    monkeypatch.setattr(engine, "run_bounded", after_inventory)
    report = engine.run(tmp_path, checks=["links", "documents"])
    assert report["metrics"]["worker_read_bytes"] > 0
    assert any(f["code"] == "missing-anchor" for f in report["findings"])


def test_body_over_prefetch_cap_retains_independent_worker_budgets(tmp_path):
    raw = b"[missing](missing.md)\n\n" + b"A" * (1024 * 1024)
    (tmp_path / "large.md").write_bytes(raw)
    (tmp_path / ".fifan-maintenance.json").write_text(
        json.dumps({"include": ["*.md"], "max_total_bytes": len(raw)}))
    report = engine.run(tmp_path, checks=["documents", "links"])
    assert report["metrics"]["worker_read_bytes"] == len(raw) * 2
    assert any(f["code"] == "missing-target" for f in report["findings"])


def test_failed_group_member_preserves_real_link_failure(tmp_path):
    (tmp_path / "a.md").write_text("[missing](missing.md)\n\ncomplete: " + "6" * 5000)
    report = engine.run(tmp_path, checks=["links", "documents"])
    assert report["has_failures"]
    assert {(f["check"], f["code"]) for f in report["findings"]} == {
        ("links", "missing-target"), ("documents", "worker_incomplete")}


@pytest.mark.parametrize("checks", [["links", "documents"], ["documents", "links"]])
def test_prefetch_hits_debit_each_check_budget(tmp_path, checks):
    (tmp_path / "a.md").write_text("a" * 32)
    (tmp_path / "b.md").write_text("[dead](missing.md)")
    (tmp_path / ".fifan-maintenance.json").write_text(
        json.dumps({"include": ["*.md"], "max_total_bytes": 32}))

    grouped = engine.run(tmp_path, checks=checks)
    for name in checks:
        separate = engine.run(tmp_path, checks=[name])
        for field in ("findings", "coverage"):
            assert [f for f in grouped[field] if f["check"] == name] == [
                f for f in separate[field] if f["check"] == name]
    assert grouped["metrics"]["worker_read_bytes"] == 0


def _inject_worker(monkeypatch, setup, *, timeout=None):
    run_worker = engine.run_bounded
    calls = []

    def injected(command, **kwargs):
        calls.append(command[-1])
        if timeout is not None:
            kwargs["timeout"] = min(timeout, kwargs["timeout"])
        command = [sys.executable, "-c", setup + "\nfrom fifan_maintenance import worker; sys.exit(worker.main())", command[-1]]
        return run_worker(command, **kwargs)

    monkeypatch.setattr(engine, "run_bounded", injected)
    return calls


@pytest.mark.parametrize("budget_reads", [2, 3])
def test_exact_worker_error_debits_measured_reads(tmp_path, monkeypatch, budget_reads):
    raw = b"# Test"
    (tmp_path / "a.md").write_bytes(raw)
    (tmp_path / ".fifan-maintenance.json").write_text(
        json.dumps({"max_total_bytes": len(raw) * budget_reads}))
    calls = _inject_worker(monkeypatch, """
import sys
from fifan_maintenance.checks import documents
def fail(ctx):
    ctx.read_bytes("a.md")
    raise RuntimeError("controlled failure after a successful read")
documents.run = fail
""")

    report = engine.run(tmp_path, files=["a.md"], checks=["documents", "links"])
    assert report["metrics"]["worker_read_bytes"] == len(raw) * (budget_reads - 1)
    assert calls == (["documents"] if budget_reads == 2 else ["documents", "links"])
    assert [c["status"] for c in report["coverage"][1:]] == [
        "Unknown", "Unknown" if budget_reads == 2 else "Passed"]


def test_exact_worker_timeout_prevents_budget_reissue(tmp_path, monkeypatch):
    (tmp_path / "a.md").write_text("# A")
    calls = []

    def timeout(command, **kwargs):
        calls.append(command[-1])
        raise TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(engine, "run_bounded", timeout)
    report = engine.run(tmp_path, files=["a.md"], checks=["documents", "links"])

    assert calls == ["documents"]
    assert [c["status"] for c in report["coverage"][1:]] == ["Unknown", "Not run"]


def test_reads_rejected_after_drift_still_debit_budget(tmp_path, monkeypatch):
    a, b = tmp_path / "a.md", tmp_path / "b.md"
    raw = b"# A"
    a.write_bytes(raw)
    b.write_bytes(raw)
    (tmp_path / ".fifan-maintenance.json").write_text(
        json.dumps({"max_total_bytes": len(raw)}))
    inode = a.stat().st_ino
    read = os.read
    measured = []

    def grow_after_read(fd, count):
        data = read(fd, count)
        if data and os.fstat(fd).st_ino == inode:
            measured.append(len(data))
            with a.open("ab") as stream:
                stream.write(b"+")
        return data

    monkeypatch.setattr(os, "read", grow_after_read)
    report = engine.run(tmp_path, files=["a.md", "b.md"], checks=["links"])

    assert measured == [len(raw)]
    assert report["metrics"]["inventory_read_bytes"] == len(raw)
    assert report["metrics"]["worker_read_bytes"] == 0
    assert report["files"]["a.md"]["sha256"] is None
    assert report["files"]["b.md"]["sha256"] is None
    assert any(f["path"] == "a.md" and f["code"] == "read_error" for f in report["findings"])


def test_group_timeout_replays_completed_first_result(tmp_path, monkeypatch):
    (tmp_path / "a.md").write_text("[missing](missing.md)\n")
    calls = _inject_worker(monkeypatch, """
import sys
import time
from fifan_maintenance.checks import documents
def hang(ctx):
    time.sleep(10)
documents.run = hang
""", timeout=1)

    report = engine.run(tmp_path, checks=["links", "documents"])

    assert calls == ["links,documents"]
    assert [c["status"] for c in report["coverage"][1:]] == ["Failed", "Unknown"]
    assert report["has_failures"]
    assert {(f["check"], f["code"]) for f in report["findings"]} == {
        ("links", "missing-target"), ("documents", "worker_incomplete")}
