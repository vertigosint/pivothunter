"""Markdown safety for reports: third-party and LLM text never becomes report structure.

- `md`: an inline value (domain, certificate subject, tag). Newlines collapse, and every
  character that can open Markdown or HTML structure is backslash-escaped, so a value can never
  start a link, an image (tracking pixel), a table cell, a heading or raw HTML.
- `defang`: indicators made non-clickable (`hxxp`, `example[.]com`, `192.0.2[.]1`) so a report
  pasted into a mail client or wiki does not turn them into live links.
- `prose`: LLM text. Escaped like `md` but keeps paragraphs and the `[E:12]` citations, and
  defangs the indicators it names.
"""

from __future__ import annotations

import re

# Parentheses only matter right after a closing bracket ("[text](url)"): every bracket is
# escaped except those of citations, which `_paragraph` handles.
_SPECIAL = re.compile(r"([\\`*_{}\[\]<>#|!~&])")
_CITE = re.compile(r"\[E:\s*\d{1,4}(?:\s*[,;]\s*E:\s*\d{1,4})*\]")
_SCHEME = re.compile(r"\b(http|ftp)(s?)(://)", re.IGNORECASE)
_IPV4 = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3})(\d{1,3})(?![\w.]*\w)")
_DOMAIN = re.compile(
    r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+)([a-z]{2,24})(?![\w-]|\.[a-z0-9])",
    re.IGNORECASE,
)
# File names the text may name ("scoring.yaml", "a.png"). Suffixes that are also TLDs used in
# phishing (.zip, .mov) or country codes (.md, .py, .sh) are deliberately not listed.
FILE_SUFFIXES = frozenset(
    {"yaml", "yml", "json", "txt", "csv", "html", "j2", "log", "png", "jpg", "jpeg", "gif"}
    | {"svg", "pdf", "exe", "dll", "js", "css"}
)
MAX_VALUE = 500


def md(value: object) -> str:
    text = " ".join(str(value if value is not None else "").split())
    if len(text) > MAX_VALUE:
        text = text[: MAX_VALUE - 1] + "…"
    return _SPECIAL.sub(r"\\\1", text)


def _defang_text(text: str) -> str:
    def scheme(m: re.Match[str]) -> str:
        return f"{'hxxp' if m.group(1).lower() == 'http' else 'fxp'}{m.group(2)}[:]//"

    text = _SCHEME.sub(scheme, text)
    text = _IPV4.sub(lambda m: f"{m.group(1)[:-1]}[.]{m.group(2)}", text)

    def domain(m: re.Match[str]) -> str:
        if m.group(2).lower() in FILE_SUFFIXES:
            return m.group(0)
        return f"{m.group(1)[:-1]}[.]{m.group(2)}"

    return _DOMAIN.sub(domain, text)


def defang(value: object) -> str:
    """Escape, then defang: the brackets it adds are the only unescaped ones, and with no
    parenthesis after them they cannot form a link."""
    return _defang_text(md(value))


def _paragraph(paragraph: str) -> str:
    cites: list[str] = []

    def keep(m: re.Match[str]) -> str:
        cites.append(re.sub(r"\s+", "", m.group(0)))
        return f"\x00{len(cites) - 1}\x00"

    text = " ".join(_CITE.sub(keep, paragraph.replace("\x00", "")).split())
    text = _defang_text(_SPECIAL.sub(r"\\\1", text))
    text = re.sub(r"\x00(\d+)\x00", lambda m: cites[int(m.group(1))], text)
    text = text.replace("](", "]\\(")  # "[E:4](https://…)" must not become a link
    # A paragraph starting with "-", "+", "=" or "1. " / "1) " could still become a list or a
    # heading. CommonMark escapes an ordered-list marker after its digits ("1\."): a backslash
    # before a digit is no escape and shows ("\85.137…", HR-17 2026-11-16). Digits that are not
    # followed by "." or ")" and a space ("85.137.56[.]245") form no list.
    text = re.sub(r"^([-+=])", r"\\\1", text)
    return re.sub(r"^(\d{1,9})([.)])(?=\s|$)", r"\1\\\2", text)


def prose(value: object) -> str:
    raw = str(value if value is not None else "")
    return "\n\n".join(_paragraph(p) for p in re.split(r"\n\s*\n", raw) if p.strip())
