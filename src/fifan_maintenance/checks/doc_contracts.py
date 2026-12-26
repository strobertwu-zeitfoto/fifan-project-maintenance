"""Check explicitly bound documentation facts without importing project code."""
from __future__ import annotations

import ast
from bisect import bisect_left
import hashlib
import json
from pathlib import PurePosixPath
import re
import shlex

from .configs import _pointer, parse
from ..models import Finding
from ..project import relative_parts, strict_json


def validate_contracts(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("documentation_contracts must be a list of at most 64 objects")
    common = {"kind", "document", "source"}
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError("invalid documentation contract")
        kind = item.get("kind")
        fields = ({"executable"} if kind == "cli" else {"prefix", "pointer"}
                  if kind in ("default", "version") else None)
        if fields is None or set(item) - (common | fields | {"symbol"}) or not (common | fields) <= set(item):
            raise ValueError("invalid documentation contract")
        for key, value in item.items():
            if not isinstance(value, str) or (not value and key != "pointer") or len(value) > 1024:
                raise ValueError("invalid documentation contract field")
        for key in ("document", "source"):
            relative_parts(item[key])
        if not item["document"].lower().endswith((".md", ".markdown")):
            raise ValueError("documentation contract document must be Markdown")
        if item["source"].endswith(".py") != ("symbol" in item):
            raise ValueError("Python documentation contract sources require a literal module symbol")
        if "symbol" in item and not item["symbol"].isidentifier():
            raise ValueError("invalid documentation contract symbol")
        if kind != "cli" and item["pointer"] and not item["pointer"].startswith("/"):
            raise ValueError("invalid documentation contract pointer")
        if kind == "cli" and not re.fullmatch(r"[\w./-]+", item["executable"]):
            raise ValueError("invalid documented executable")


def _reference_stays_local(node, parents):
    parent = parents[node]
    while isinstance(parent, (ast.Attribute, ast.Subscript)) and parent.value is node:
        if isinstance(parent.ctx, (ast.Store, ast.Del)):
            return False
        node, parent = parent, parents[parent]
    # A reference can escape through a container, argument or return, as
    # well as through a direct assignment.
    return (
        isinstance(parent, ast.Expr)
        or (isinstance(parent, (ast.If, ast.While, ast.IfExp, ast.Assert)) and parent.test is node)
        or (isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not))
    )


def _literal_source(text, item):
    suffix = PurePosixPath(item["source"]).suffix
    if suffix == ".py":
        # Multiple or conditional definitions are deliberately outside this fixed subset.
        module = ast.parse(text)
        parents = {child: node for node in ast.walk(module) for child in ast.iter_child_nodes(node)}
        symbol = item["symbol"]
        for node in parents:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if any(alias.name == "*" or (alias.asname or alias.name.split(".")[0]) == symbol
                       for alias in node.names):
                    raise ValueError("literal symbol may be rebound by import")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)):
                if node.name == symbol:
                    raise ValueError("literal symbol is rebound")
            elif type(node).__name__ in {"MatchAs", "MatchStar", "MatchMapping"}:
                if symbol in (getattr(node, "name", None), getattr(node, "rest", None)):
                    raise ValueError("literal symbol is rebound by pattern")
            elif (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                  and node.id in {"globals", "locals", "vars"}
                  and not (isinstance(parents[node], ast.Call) and parents[node].func is node)):
                raise ValueError("namespace function may be aliased")
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                  and node.func.id in {"globals", "locals", "vars"} and not (node.args or node.keywords)
                  and not _reference_stays_local(node, parents)):
                raise ValueError("module namespace may be modified")
        matches = []
        for node in parents:
            if not isinstance(node, ast.Name) or node.id != symbol:
                continue
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                matches.append(node)
            elif not _reference_stays_local(node, parents):
                raise ValueError("bound source reference may escape")
        if len(matches) != 1:
            raise ValueError("literal symbol unavailable")
        for node in module.body:
            if ((isinstance(node, ast.Assign) and node.targets == matches)
                    or (isinstance(node, ast.AnnAssign) and [node.target] == matches)):
                value = node.value
                # Select the relevant literal leaf before evaluation so other,
                # unrelated computed defaults do not invalidate this fact.
                for token in item.get("pointer", "").split("/")[1:]:
                    key = token.replace("~1", "/").replace("~0", "~")
                    if not isinstance(value, ast.Dict) or any(not isinstance(k, ast.Constant) for k in value.keys):
                        raise ValueError("cannot statically select field")
                    selected = [child for k, child in zip(value.keys, value.values) if k.value == key]
                    if len(selected) != 1:
                        raise ValueError("missing or ambiguous field")
                    value = selected[0]
                return ast.literal_eval(value), value.lineno
        raise ValueError("literal symbol unavailable")
    if suffix not in (".json", ".toml"):
        raise ValueError("unsupported contract source")
    return _pointer(parse(text, suffix), item.get("pointer", "")), None


_COMMAND_WORD = r"[\w-]+"
_FLAG = re.compile(r"--[\w-]+|-[a-zA-Z]")
_NEGATIVE_NUMBER = re.compile(r"-(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_SHELL_CONTROL_PREFIX = re.compile(r"^[ \t]*(?:(?:if|elif|while|until|then|else|do|time|!|\{)[ \t]+)+")


def _command_catalog(value):
    if not isinstance(value, dict) or not value:
        raise ValueError("expected a command-to-flags object")
    for command, flags in value.items():
        if (not isinstance(command, str) or not re.fullmatch(r"[\w-]+(?: [\w-]+)*", command)
                or not isinstance(flags, list)
                or any(not isinstance(flag, str) or not _FLAG.fullmatch(flag) for flag in flags)):
            raise ValueError("invalid command catalog")
    return value


def _claims(text):
    from markdown_it import MarkdownIt
    from markdown_it.rules_inline.backticks import backtick

    def locate_backticks(state, silent):
        start, count = state.pos, len(state.tokens)
        matched = backtick(state, silent)
        if not silent and len(state.tokens) > count and state.tokens[-1].type == "code_inline":
            state.tokens[-1].meta["source_span"] = (start, state.pos)
        return matched

    parser = MarkdownIt("commonmark")
    parser.inline.ruler.at("backticks", locate_backticks)
    for token in parser.parse(text):
        if token.type == "fence" and token.info.strip() in {"sh", "shell", "bash", "zsh", "console"}:
            continued = False
            for offset, line in enumerate(token.content.split("\n"), 2):
                continues = _shell_segments(line)[0].rstrip().endswith(("\\", "&&", "||", "|"))
                yield token.map[0] + offset, line, not (continued or continues)
                continued = continues
        elif token.type == "inline" and token.map:
            newlines = [index for index, char in enumerate(token.content) if char == "\n"]
            for child in token.children or ():
                if child.type == "code_inline":
                    start, end = child.meta["source_span"]
                    offset = bisect_left(newlines, start)
                    yield token.map[0] + offset + 1, child.content, offset == bisect_left(newlines, end)


def _shell_segments(text):
    quote = None
    escaped = False
    word_start = True
    starts = [0]
    for position, char in enumerate(text):
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "#" and word_start:
            text = text[:position]
            break
        elif char in ";|&()":
            starts.append(position + 1)
            word_start = True
            continue
        else:
            word_start = char.isspace()
            continue
        word_start = False
    segments = [text[start:end - 1] for start, end in zip(starts, starts[1:])]
    return text, segments + [text[starts[-1]:]]


def _invocation_words(value, executable):
    value, segments = _shell_segments(value.strip().removeprefix("$ "))
    for index, segment in enumerate(segments):
        control_prefix = _SHELL_CONTROL_PREFIX.match(segment)
        if control_prefix:
            segment = segment[control_prefix.end():]
        lexer = shlex.shlex(segment, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        words = []
        malformed = False
        try:
            words.extend(lexer)
        except ValueError:
            malformed = True
        prefix = 0
        while prefix < len(words) and re.match(r"[a-zA-Z_]\w*=", words[prefix]):
            prefix += 1
        if prefix == len(words) or words[prefix] != executable:
            continue
        if (malformed or index or len(segments) > 1 or prefix or control_prefix
                or any(any(char in word for char in "$`<>") for word in words)
                or re.search(r"""(?:^|\s)['"]--""", value)):
            return []
        return words[1:]
    return None


def _cli_findings(text, item, catalog, source_evidence):
    executable = item["executable"]
    command_words = {tuple(command.split()): flags for command, flags in catalog.items()}
    prefixes = {command[:length] for command in command_words for length in range(1, len(command))}
    found = False
    for line, value, complete in _claims(text):
        words = _invocation_words(value, executable)
        if words is None:
            continue
        found = True
        try:
            if not complete or not words:
                raise ValueError("subcommand unavailable")
            commands = [command for command in command_words if tuple(words[:len(command)]) == command]
            if not commands:
                if words[0].startswith("-") or not re.fullmatch(_COMMAND_WORD, words[0]):
                    raise ValueError("global options unavailable")
                length = 1
                while (length < len(words) and tuple(words[:length]) in prefixes
                       and not words[length].startswith("-") and re.fullmatch(_COMMAND_WORD, words[length])):
                    length += 1
                command = " ".join(words[:length])
                yield Finding("doc_contracts", "unknown_command", "说明中的命令未登记于明确指定的命令清单",
                              item["document"], line,
                              evidence={"issue_sha256": _identity_digest(command),
                                        **source_evidence, "command": command})
                continue
            command = max(commands, key=len)
            args = words[len(command):]
            if "--" in args:
                args = args[:args.index("--")]
            flags = set()
            unverified = False
            for arg in args:
                if not arg.startswith("-") or arg == "-" or _NEGATIVE_NUMBER.fullmatch(arg):
                    continue
                flag = arg.split("=", 1)[0]
                if _FLAG.fullmatch(flag):
                    flags.add(flag)
                else:
                    unverified = True
            for flag in sorted(flags - set(command_words[command])):
                yield Finding("doc_contracts", "unknown_flag", "说明中的参数未登记于该命令",
                              item["document"], line,
                              evidence={"issue_sha256": _identity_digest((command, flag)),
                                        **source_evidence, "command": " ".join(command), "flag": flag})
            if unverified:
                raise ValueError("option syntax unavailable")
        except ValueError:
            yield Finding("doc_contracts", "invocation_unverified", "无法静态核实此命令示例",
                          item["document"], line, status="Unknown", evidence=source_evidence)
    if not found:
        yield Finding("doc_contracts", "claim_not_found", "说明中找不到指定程序的命令示例",
                      item["document"], status="Unknown", evidence=source_evidence)


def _scalar(value):
    return type(value) in (bool, int, float, str, type(None))


def _value_findings(text, item, expected, source_evidence):
    if not _scalar(expected):
        raise ValueError("expected a literal scalar")
    count = 0
    for line, value in enumerate(re.split(r"\r\n?|\n", text), 1):
        if not value.startswith(item["prefix"]):
            continue
        count += 1
        observed = value[len(item["prefix"]):].strip()
        observed = observed[1:-1] if observed.startswith("`") and observed.endswith("`") else observed
        if type(expected) is str:
            equal = observed == expected
        else:
            try:
                actual = strict_json(observed)
            except ValueError:
                actual = observed
            equal = type(actual) is type(expected) and actual == expected
        if not equal:
            yield Finding("doc_contracts", item["kind"] + "_mismatch", "说明中的值与明确绑定的声明不一致",
                          item["document"], line, evidence=source_evidence)
    if not count:
        yield Finding("doc_contracts", "claim_not_found", "说明中找不到配置的声明位置",
                      item["document"], status="Unknown", evidence=source_evidence)


def _identity_digest(value):
    # Compute identity before bounding display evidence. Contract selectors may
    # contain private text, so neither the selector prefix nor values are exposed.
    payload = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def run(ctx):
    findings = []
    entries = ctx.config.get("documentation_contracts", [])
    if not entries:
        return [Finding("doc_contracts", "no_contracts", "未配置说明核对范围", status="Not run", severity="info")]
    bodies = {}
    sources = {}
    documents = {}
    examined = False
    for item in entries:
        document, source = item["document"], item["source"]
        evidence = {"contract_sha256": _identity_digest(item), "source": source}
        for name in ("symbol", "pointer", "executable"):
            if name in item:
                evidence[name] = item[name]
        if document not in ctx.files:
            if not ctx.config.get("_task") or document in ctx.config["_task"]["sources"]:
                findings.append(Finding("doc_contracts", "document_unavailable", "已绑定的说明未纳入盘点",
                                        document, status="Unknown", evidence=evidence))
            continue
        examined = True
        try:
            key = (source, item.get("symbol"), item.get("pointer"))
            if key not in sources:
                if source not in bodies:
                    bodies[source] = ctx.read_bytes(source).decode("utf-8")
                sources[key] = _literal_source(bodies[source], item)
            value, source_line = sources[key]
            evidence = {**evidence, "source_line": source_line}
            if document not in documents:
                documents[document] = ctx.read_text(document)
            text = documents[document]
            if item["kind"] == "cli":
                findings.extend(_cli_findings(text, item, _command_catalog(value), evidence))
            else:
                findings.extend(_value_findings(text, item, value, evidence))
        except (OSError, ValueError, SyntaxError, KeyError, IndexError, TypeError, RecursionError):
            findings.append(Finding("doc_contracts", "contract_unverified", "无法在本轮范围内核实说明依据",
                                    document, status="Unknown", evidence=evidence))
    if not examined and not findings:
        findings.append(Finding("doc_contracts", "contracts_outside_scope", "已绑定的说明均不在本轮声明范围内",
                                status="Not run", severity="info"))
    return findings
