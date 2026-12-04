"""Parse only with public markdown-it APIs; token lines are diagnostic hints."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property
from html.parser import HTMLParser
import posixpath
import re
import unicodedata
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt


@dataclass
class Link:
    target: str
    line: int | None = None
    kind: str = "link"


class UnsupportedHTMLBase(ValueError):
    """A relative link depends on an HTML base outside the supported subset."""


@dataclass
class Document:
    links: list[Link] = field(default_factory=list)
    anchors: set[str] = field(default_factory=set)
    paragraphs: list[tuple[int, str]] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    base_href: str | None = None

    def link_url(self, target):
        """Apply a local HTML base without opening or fetching anything."""
        url = urlsplit(target)
        if url.scheme or not self.base_href:
            return url
        base_path = self._local_base_path
        if base_path is None:
            raise UnsupportedHTMLBase
        if url.netloc or url.path.startswith("/"):
            return url
        if not url.path:
            return url._replace(path=base_path)
        directory = base_path
        if not base_path.endswith(("/", "/.", "/..")) and base_path not in (".", ".."):
            directory = posixpath.dirname(base_path)
        return url._replace(path=posixpath.join(directory, url.path))

    @cached_property
    def _local_base_path(self):
        href = self.base_href
        if any(ord(char) < 32 for char in href) or href != href.strip(" "):
            return None
        try:
            base = urlsplit(href)
            decoded = unquote(base.path, errors="strict")
        except ValueError:
            return None
        # Rooted, network and ambiguous URL spellings need the actual host URL.
        # Leave dot components for the consumer's project-root/path checks.
        if (base.scheme or base.netloc or base.query or base.fragment or not base.path
                or decoded.startswith("/") or decoded.count("/") != base.path.count("/")
                or "\\" in decoded or any(ord(char) < 32 for char in decoded)
                or re.search(r"%(?![0-9a-fA-F]{2})", base.path)
                or any(after in (".", "..") and before != after
                       for before, after in zip(base.path.split("/"), decoded.split("/")))):
            return None
        return base.path


class _HTML(HTMLParser):
    # Older HTMLParser versions only recognize script/style as raw text.
    # Current versions already recognize the additional HTML text elements.
    CDATACONTENT_ELEMENTS = ("script", "style", "title", "textarea", "iframe", "xmp", "noframes", "noembed")

    def __init__(self, result: Document, line: int):
        super().__init__(convert_charrefs=True)
        self.result, self.line = result, line
        self.template_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag == "template":
            self.template_depth += 1
        if self.template_depth:
            return
        attrs = dict(reversed(attrs))  # HTML keeps the first occurrence of an attribute.
        if tag == "base" and "href" in attrs:
            if self.result.base_href is None:
                self.result.base_href = attrs["href"] or ""
            attrs.pop("href")
        for key in ("href", "src"):
            target = attrs.get(key)
            # An explicit empty hyperlink (including bare href) still navigates.
            if target or (key == "href" and key in attrs and tag in ("a", "area")):
                self.result.links.append(Link(target or "", self.line + self.getpos()[0] - 1, "html"))
        for key in ("id", "name" if tag == "a" else "id"):
            if attrs.get(key):
                self.result.anchors.add(attrs[key])
        if "srcset" in attrs or "style" in attrs:
            self.result.unsupported.append("HTML srcset/style URL references are not parsed")

    handle_startendtag = handle_starttag

    def handle_endtag(self, tag):
        if tag == "template" and self.template_depth:
            self.template_depth -= 1


def github_slug(text: str) -> str:
    # GitHub keeps Unicode letters and punctuation such as underscore/hyphen.
    lowered = "".join(c.lower() for c in text)
    return "".join(c for c in lowered if c in "-_ \u200c\u200d" or unicodedata.category(c)[0] in "LM" or unicodedata.category(c) in {"Nd", "Nl", "Pc"}).replace(" ", "-")


def parse(text: str, *, html_document: bool = False) -> Document:
    result = Document()
    text = text.removeprefix("\ufeff")
    if html_document:
        parser = _HTML(result, 1)
        parser.feed(text.replace("\r\n", "\n").replace("\r", "\n"))
        parser.close()
        return result
    parser = MarkdownIt("commonmark", {"html": True})
    env = {}
    tokens = parser.parse(text, env)
    for reference in [*env.get("references", {}).values(), *env.get("duplicate_refs", [])]:
        lines = reference.get("map", [0])
        result.links.append(Link(reference["href"], lines[0] + 1, "definition"))
    counts: dict[str, int] = {}
    used: set[str] = set()
    for i, token in enumerate(tokens):
        line = token.map[0] + 1 if token.map else 1
        if token.type == "heading_open" and i + 1 < len(tokens):
            inline = tokens[i + 1]
            title = "".join(c.content for c in (inline.children or []) if c.type in {"text", "code_inline", "image"})
            base = github_slug(title)
            number = counts.get(base, 0)
            slug = base if not number else f"{base}-{number}"
            while slug in used:
                number += 1
                slug = f"{base}-{number}"
            counts[base] = number + 1
            used.add(slug)
            result.anchors.add(slug)
        if token.type == "inline":
            if i and tokens[i - 1].type == "paragraph_open":
                result.paragraphs.append((line, "".join(c.content for c in token.children or [] if c.type not in {"code_inline", "html_inline"})))
            for child in token.children or []:
                if child.type == "link_open":
                    result.links.append(Link(child.attrGet("href") or "", line))
                elif child.type == "image":
                    result.links.append(Link(child.attrGet("src") or "", line, "image"))
                elif child.type == "html_inline":
                    _HTML(result, line).feed(child.content)
            # Never interpret code_inline as a reference or unsupported construct.
            visible = " ".join(c.content for c in token.children or [] if c.type == "text")
            if re.search(r"\[[^\]]*\]\([^)]*\)", visible):
                result.unsupported.append("unparsed inline link syntax or blocked URL")
            if re.search(r"\[\[[^\]]+\]\]", visible):
                result.unsupported.append("wiki links have an unknown host-specific syntax")
            if re.search(r"\[[^\]]+\]\s*\[[^\]]*\]", visible):
                result.unsupported.append("unresolved or unsupported reference-style link")
            if re.search(r"^\s*\[[^\]]+\]:\s", visible):
                result.unsupported.append("unparsed reference definition or blocked URL")
        elif token.type == "html_block":
            _HTML(result, line).feed(token.content)
    return result
