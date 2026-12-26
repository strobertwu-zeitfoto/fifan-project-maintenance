import json

import pytest

from fifan_maintenance.cli import main
from fifan_maintenance.comparison import compare_reports


def _setup(root):
    (root / "options.py").write_text(
        'raise RuntimeError("must never execute")\n'
        'COMMANDS = {"check": ["--files"], "docs verify": ["--strict"]}\n'
        'DEFAULTS = {"seconds": 30, "other": compute()}\n'
        'DYNAMIC = compute()\n'
    )
    (root / "pyproject.toml").write_text('[project]\nversion = "2.0.0"\n')
    (root / "README.md").write_text(
        "Version: 1.0.0\nTimeout: 20\n\n"
        "Use `tool check --old-flag`.\n\n"
        "```bash\ntool archive\ntool docs verify --strict\ntool check --files $PROJECT\n```\n"
    )
    common = {"document": "README.md", "source": "options.py"}
    (root / ".fifan-maintenance.json").write_text(json.dumps({"documentation_contracts": [
        {**common, "kind": "cli", "symbol": "COMMANDS", "executable": "tool"},
        {**common, "kind": "default", "symbol": "DEFAULTS", "pointer": "/seconds", "prefix": "Timeout:"},
        {**common, "kind": "version", "source": "pyproject.toml", "pointer": "/project/version", "prefix": "Version:"}
    ]}))


def _run(root, capsys, options=(), code=0):
    assert main(["check", "--project", str(root), "--checks", "doc_contracts", "--format", "json", *options]) == code
    return json.loads(capsys.readouterr().out)


def test_real_cli_reports_drift_from_literal_sources_without_execution(tmp_path, capsys):
    _setup(tmp_path)
    report = _run(tmp_path, capsys, code=1)
    findings = {f["code"]: f for f in report["findings"]}
    assert set(findings) == {"version_mismatch", "default_mismatch", "unknown_flag", "unknown_command", "invocation_unverified"}
    assert findings["default_mismatch"]["line"] == 2
    assert findings["default_mismatch"]["evidence"]["source_line"] == 3
    assert findings["unknown_flag"]["line"] == 4 and findings["unknown_flag"]["evidence"]["flag"] == "--old-flag"
    assert findings["unknown_command"]["line"] == 7
    assert findings["invocation_unverified"]["status"] == "Unknown"
    (tmp_path / "README.md").write_text("Version: 2.0.0\nTimeout: 30\n\nUse `tool check --files README.md`.\n")
    assert not _run(tmp_path, capsys)["findings"]


def test_exact_scope_requires_separate_source_authorization(tmp_path, capsys):
    _setup(tmp_path)
    report = _run(tmp_path, capsys, ["--files", "README.md"])
    assert {f["code"] for f in report["findings"]} == {"contract_unverified"}
    assert report["metrics"]["worker_read_bytes"] == 0
    report = _run(tmp_path, capsys, ["--files", "README.md", "--reference-bodies", "options.py", "pyproject.toml"], 1)
    assert any(f["code"] == "unknown_flag" for f in report["findings"])


def test_dynamic_setting_is_unverified(tmp_path, capsys):
    _setup(tmp_path)
    config = tmp_path / ".fifan-maintenance.json"
    entries = json.loads(config.read_text())["documentation_contracts"]
    config.write_text(json.dumps({"documentation_contracts": [{**entries[1], "symbol": "DYNAMIC", "pointer": ""}]}))
    report = _run(tmp_path, capsys)
    assert [f["code"] for f in report["findings"]] == ["contract_unverified"]


def test_mutated_literals_and_shell_expansion_are_unknown(tmp_path, capsys):
    _setup(tmp_path)
    source = tmp_path / "options.py"
    source.write_text(source.read_text() + 'DEFAULTS["seconds"] = compute()\n')
    (tmp_path / "README.md").write_text(
        "Version: 2.0.0\nTimeout: 30\n\n"
        "```bash\ntool\tarchive\ntool check # --old-flag\ntool check `get_flags`\n```\n"
    )
    report = _run(tmp_path, capsys, code=1)
    assert {(f["code"], f["line"]) for f in report["findings"]} == {
        ("unknown_command", 5), ("invocation_unverified", 7), ("contract_unverified", None)}


def test_multiple_contracts_read_each_source_once(tmp_path, capsys):
    _setup(tmp_path)
    report = _run(tmp_path, capsys, ["--files", "README.md", "--reference-bodies",
                                    "options.py", "pyproject.toml"], 1)
    size = lambda path: (tmp_path / path).stat().st_size
    assert report["metrics"]["worker_read_bytes"] == sum(map(size, ("README.md", "options.py", "pyproject.toml")))


def test_nested_method_mutation_is_unknown(tmp_path, capsys):
    _setup(tmp_path)
    source = tmp_path / "options.py"
    source.write_text(source.read_text() + 'COMMANDS.get("check").append("--new")\n')
    (tmp_path / "README.md").write_text("Version: 2.0.0\nTimeout: 30\n\n`tool check --new`\n")
    assert [f["code"] for f in _run(tmp_path, capsys)["findings"]] == ["contract_unverified"]


def test_hash_in_shell_word_does_not_hide_later_option(tmp_path, capsys):
    _setup(tmp_path)
    (tmp_path / "README.md").write_text(
        "Version: 2.0.0\nTimeout: 30\n\n"
        "```bash\ntool check --files a#b --old-flag # --ignored\n"
        'tool check --files "a # b" --also-old # --also-ignored\n```\n'
    )
    assert {f["evidence"]["flag"] for f in _run(tmp_path, capsys, code=1)["findings"]} == {
        "--old-flag", "--also-old"}


@pytest.mark.parametrize("change", [
    "from overrides import DEFAULTS",
    "import overrides as DEFAULTS",
    "from overrides import *",
    'aliases = {"current": DEFAULTS}\naliases["current"]["seconds"] = 55',
    'current = itertools.chain([DEFAULTS])\nnext(current)["seconds"] = 55',
    'use(current=DEFAULTS)',
])
def test_import_rebinding_and_container_aliases_do_not_verify_default(tmp_path, capsys, change):
    _setup(tmp_path)
    source = tmp_path / "options.py"
    source.write_text(source.read_text() + change + "\n")
    (tmp_path / "README.md").write_text("Version: 2.0.0\nTimeout: 30\n\n`tool check`\n")
    report = _run(tmp_path, capsys)
    unverified = [f for f in report["findings"] if f["evidence"].get("symbol") == "DEFAULTS"]
    assert [(f["code"], f["status"]) for f in unverified] == [("contract_unverified", "Unknown")]


def test_compound_and_environment_invocations_are_reported_alongside_valid_examples(tmp_path, capsys):
    _setup(tmp_path)
    (tmp_path / "README.md").write_text(
        "Version: 2.0.0\nTimeout: 30\n\n"
        "`tool check` and `prepare && tool archive`\n"
        "Then `MODE='test mode' tool check --bad` and `tool|other`.\n\n"
        "```bash\nprepare &&\ntool archive\n"
        'echo "literal && tool archive"\n'
        'MODE=test tool check "unfinished\n```\n'
    )
    report = _run(tmp_path, capsys)
    assert [(f["code"], f["status"], f["line"]) for f in report["findings"]] == [
        ("invocation_unverified", "Unknown", line) for line in [4, 5, 5, 9, 11]]


def test_inline_code_locations_follow_markdown_lines(tmp_path, capsys):
    _setup(tmp_path)
    (tmp_path / "README.md").write_text(
        "Version: 2.0.0\nTimeout: 30\n\n"
        'Start with \\`escaped and\n'
        '[read](https://example.invalid/`tool-fake`) before `tool check --first`,\n'
        "then ``tool check --second``.\n\n"
        "> Use another example\n> `tool check --third`.\n\n"
        "`tool check\n--fourth`\n"
    )
    report = _run(tmp_path, capsys, code=1)
    assert [(f["line"], f["evidence"].get("flag")) for f in report["findings"]] == [
        (5, "--first"), (6, "--second"), (9, "--third"), (11, None)]


def test_short_flags_are_checked_until_end_of_options(tmp_path, capsys):
    _setup(tmp_path)
    source = tmp_path / "options.py"
    source.write_text(source.read_text().replace('"--files"', '"--files", "-f"'))
    (tmp_path / "README.md").write_text(
        "Version: 2.0.0\nTimeout: 30\n\n"
        "`tool check -f -z=secret-fixture -1 -0.6 -.5 -1e-5 -- -b --old`\n"
        "`tool check -fx`\n"
    )
    report = _run(tmp_path, capsys, code=1)
    assert [(f["code"], f["evidence"].get("flag")) for f in report["findings"]] == [
        ("unknown_flag", "-z"), ("invocation_unverified", None)]


@pytest.mark.parametrize(("old", "new"), [("archive", "obsolete"), ("docs archive", "docs obsolete")])
def test_unknown_command_identity_ignores_source_and_document_line_drift(tmp_path, capsys, old, new):
    _setup(tmp_path)
    source = tmp_path / "options.py"
    document = tmp_path / "README.md"
    document.write_text(f"Version: 2.0.0\nTimeout: 30\n\n`tool {old}`\n")
    before = _run(tmp_path, capsys, code=1)
    source.write_text("\n" + source.read_text())
    document.write_text("\n" + document.read_text())
    shifted = _run(tmp_path, capsys, code=1)
    assert compare_reports(before, shifted)["counts"]["existing"] == 1
    assert compare_reports(before, shifted)["counts"]["new"] == 0
    document.write_text(document.read_text().replace(f"tool {old}", f"tool {new}"))
    changed = compare_reports(shifted, _run(tmp_path, capsys, code=1))
    assert [f["evidence"]["command"] for f in changed["new"]] == [new]
    assert [f["evidence"]["command"] for f in changed["resolved"]] == [old]


def test_default_markdown_explains_contract_findings_without_disclosing_values(tmp_path, capsys):
    _setup(tmp_path)
    (tmp_path / "README.md").write_text(
        "Version: secret=simulated-version\nTimeout: 20\n\n"
        "`tool check --password=simulated-password`\n`tool obsolete`\n"
    )
    assert main(["check", "--project", str(tmp_path), "--checks", "doc_contracts"]) == 1
    markdown = capsys.readouterr().out
    for text in ("README.md:4", "options.py:2", "options.py:3", "pyproject.toml", "/project/version",
                 "/seconds", "COMMANDS", "check", "obsolete", "--password"):
        assert f"`{text}`" in markdown
    assert "simulated-version" not in markdown
    assert "simulated-password" not in markdown


@pytest.mark.parametrize("change", [
    'globals()["DEFAULTS"] = {"seconds": 55}',
    'namespace = globals()\nnamespace["DEFAULTS"] = {"seconds": 55}',
    'globals().update(DEFAULTS={"seconds": 55})',
    'g = globals\ng()["DEFAULTS"] = {"seconds": 55}',
])
def test_dynamic_module_namespace_writes_are_unverified(tmp_path, capsys, change):
    _setup(tmp_path)
    source = tmp_path / "options.py"
    source.write_text(source.read_text() + change + "\n")
    (tmp_path / "README.md").write_text("Version: 2.0.0\nTimeout: 30\n\n`tool check`\n")
    report = _run(tmp_path, capsys)
    assert any(f["status"] == "Unknown" and f["evidence"].get("symbol") == "DEFAULTS"
               for f in report["findings"])


def test_shell_reserved_words_do_not_hide_invocations_or_match_echo_text(tmp_path, capsys):
    _setup(tmp_path)
    (tmp_path / "README.md").write_text(
        "Version: 2.0.0\nTimeout: 30\n\n"
        "`tool check`\n`if tool archive; then echo ok; fi`\n"
        '`echo "if tool archive; then tool archive; fi"`\n'
        "`if ready; then tool archive; fi`\n"
    )
    report = _run(tmp_path, capsys)
    assert [(f["line"], f["status"]) for f in report["findings"]] == [(5, "Unknown"), (7, "Unknown")]


def test_contract_prefix_distinguishes_errors_without_disclosing_values(tmp_path, capsys):
    _setup(tmp_path)
    config = tmp_path / ".fifan-maintenance.json"
    entries = json.loads(config.read_text())["documentation_contracts"]
    entries.append({**entries[1], "prefix": "Other:"})
    config.write_text(json.dumps({"documentation_contracts": entries}))
    report_text = "Version: 2.0.0\nTimeout: {}\nOther: {}\n\n`tool check`\n"
    (tmp_path / "README.md").write_text(report_text.format("simulated-value", 30))
    before = _run(tmp_path, capsys, code=1)
    (tmp_path / "README.md").write_text(report_text.format(30, "simulated-value"))
    after = _run(tmp_path, capsys, code=1)
    comparison = compare_reports(before, after)
    assert [f["line"] for f in comparison["new"]] == [3]
    assert [f["line"] for f in comparison["resolved"]] == [2]
    assert "simulated-value" not in json.dumps(comparison)
    assert "Timeout:" not in json.dumps(comparison)
    assert "Other:" not in json.dumps(comparison)


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
def test_unicode_separator_does_not_advance_document_source_lines(tmp_path, capsys, newline):
    _setup(tmp_path)
    document = ["Version: 2.0.0\u2028Timeout: 30", "Timeout: 20", "",
                "```sh", "echo a\u2028b", "tool archive", "```"]
    (tmp_path / "README.md").write_bytes(newline.join(document).encode("utf-8"))
    report = _run(tmp_path, capsys, code=1)
    assert [(f["line"], f["code"]) for f in report["findings"]] == [
        (1, "version_mismatch"), (2, "default_mismatch"), (6, "unknown_command")]


def test_truncated_unknown_command_display_does_not_merge_full_identities(tmp_path, capsys):
    _setup(tmp_path)
    document = tmp_path / "README.md"
    template = "Version: 2.0.0\nTimeout: 30\n\n`tool " + "a" * 1200 + "{}`\n"
    document.write_text(template.format("a"))
    before = _run(tmp_path, capsys, code=1)
    document.write_text(template.format("b"))
    after = _run(tmp_path, capsys, code=1)
    assert before["findings"][0]["evidence"]["command"] == after["findings"][0]["evidence"]["command"]
    comparison = compare_reports(before, after)
    assert comparison["counts"]["new"] == comparison["counts"]["resolved"] == 1
