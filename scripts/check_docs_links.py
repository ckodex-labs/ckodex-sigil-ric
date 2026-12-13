#!/usr/bin/env python3
"""Verify that relative Markdown links in repository docs resolve on disk.

Scans `README.md`, `CHANGELOG.md`, `docs/**/*.md`, and `bindings/**/*.md`
for Markdown links `[text](target)` (and reference definitions `[id]: target`),
skipping fenced code blocks, inline backtick code spans, and external
`http://` / `https://` / `mailto:` links. Anchors (`#fragment`) are stripped
before checking whether the target resolves to an existing file or directory.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
from urllib.parse import unquote


ROOT = Path(__file__).resolve().parents[1]
EXTERNAL_PREFIXES = ("http://", "https://", "mailto:")
REF_DEF_RE = re.compile(r"^\s*\[([^\]]+)\]:\s*(.+?)\s*$")
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")


def strip_inline_code(line: str) -> str:
    """Replace inline backtick code spans with spaces while preserving line layout."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if line[i] != "`":
            out.append(line[i])
            i += 1
            continue
        tick_end = i
        while tick_end < n and line[tick_end] == "`":
            tick_end += 1
        tick_len = tick_end - i
        close_idx = _find_closing_backticks(line, tick_end, tick_len)
        if close_idx == -1:
            out.append(line[i:tick_end])
            i = tick_end
        else:
            out.append(" ")
            i = close_idx + tick_len
    return "".join(out)


def _find_closing_backticks(line: str, start: int, tick_len: int) -> int:
    i = start
    n = len(line)
    while i < n:
        if line[i] != "`":
            i += 1
            continue
        end = i
        while end < n and line[end] == "`":
            end += 1
        if end - i == tick_len:
            return i
        i = end
    return -1


def extract_inline_targets(line: str) -> list[str]:
    """Extract raw link destinations from `[text](target)` occurrences in a line."""
    targets: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        bracket_start = _find_unescaped(line, "[", i)
        if bracket_start == -1:
            break
        bracket_end = _find_matching_bracket(line, bracket_start + 1)
        if bracket_end == -1:
            i = bracket_start + 1
            continue
        if bracket_end + 1 < n and line[bracket_end + 1] == "(":
            dest, after_paren = _parse_paren_destination(line, bracket_end + 2)
            if dest is not None:
                targets.append(dest)
                i = after_paren
                continue
        i = bracket_end + 1
    return targets


def _find_unescaped(text: str, ch: str, start: int) -> int:
    i = start
    n = len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == ch:
            return i
        i += 1
    return -1


def _find_matching_bracket(text: str, start: int) -> int:
    depth = 1
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _parse_paren_destination(line: str, start: int) -> tuple[str | None, int]:
    n = len(line)
    i = start
    while i < n and line[i].isspace():
        i += 1
    if i >= n:
        return None, start
    if line[i] == "<":
        end_angle = _find_unescaped(line, ">", i + 1)
        if end_angle == -1:
            return None, start
        dest = line[i + 1 : end_angle].strip()
        close_paren = line.find(")", end_angle + 1)
        if close_paren == -1:
            return None, start
        return dest, close_paren + 1

    depth = 0
    dest_chars: list[str] = []
    while i < n:
        ch = line[i]
        if ch == "\\":
            if i + 1 < n:
                dest_chars.append(line[i + 1])
                i += 2
                continue
            break
        if ch == "(":
            depth += 1
            dest_chars.append(ch)
        elif ch == ")":
            if depth == 0:
                return "".join(dest_chars).strip(), i + 1
            depth -= 1
            dest_chars.append(ch)
        elif ch.isspace() and depth == 0:
            close_paren = _find_closing_paren(line, i)
            if close_paren == -1:
                return None, start
            return "".join(dest_chars).strip(), close_paren + 1
        else:
            dest_chars.append(ch)
        i += 1
    return None, start


def _find_closing_paren(line: str, start: int) -> int:
    i = start
    n = len(line)
    in_quote: str | None = None
    while i < n:
        ch = line[i]
        if ch == "\\":
            i += 2
            continue
        if in_quote:
            if ch == in_quote:
                in_quote = None
        elif ch in ('"', "'"):
            in_quote = ch
        elif ch == ")":
            return i
        i += 1
    return -1


def parse_reference_target(raw_rhs: str) -> str:
    """Extract the destination token from a `[label]: target "title"` definition."""
    rhs = raw_rhs.strip()
    if rhs.startswith("<"):
        end_angle = _find_unescaped(rhs, ">", 1)
        if end_angle != -1:
            return rhs[1:end_angle].strip()
    return rhs.split(None, 1)[0]


def collect_markdown_files(root: Path) -> list[Path]:
    """Collect README.md, CHANGELOG.md, docs/**/*.md, and bindings/**/*.md."""
    files: list[Path] = []
    for name in ("README.md", "CHANGELOG.md"):
        candidate = root / name
        if candidate.is_file():
            files.append(candidate)
    for subdir in ("docs", "bindings"):
        base = root / subdir
        if base.is_dir():
            files.extend(sorted(base.rglob("*.md")))
    return files


def is_external(target: str) -> bool:
    return target.lower().startswith(EXTERNAL_PREFIXES)


def resolve_relative_target(root: Path, md_file: Path, target: str) -> Path | None:
    """Resolve a non-external link target against disk, or return None if anchor-only."""
    path_part = target.split("#", 1)[0].split("?", 1)[0].strip()
    if not path_part:
        return None
    decoded = unquote(path_part)
    if decoded.startswith("/"):
        return (root / decoded.lstrip("/")).resolve()
    return (md_file.parent / decoded).resolve()


def check_file(root: Path, md_file: Path) -> tuple[int, list[str]]:
    """Return `(checked_link_count, violations)` for one Markdown file."""
    text = md_file.read_text(encoding="utf-8")
    rel_file = md_file.relative_to(root).as_posix()
    fence_char: str | None = None
    fence_len = 0
    checked = 0
    violations: list[str] = []

    for lineno, line in enumerate(text.splitlines(), 1):
        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker, tail = fence_match.group(1), fence_match.group(2)
            if fence_char is None:
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and not tail.strip():
                fence_char = None
                fence_len = 0
                continue
        if fence_char is not None:
            continue

        targets: list[str] = []
        ref_match = REF_DEF_RE.match(line)
        if ref_match:
            targets.append(parse_reference_target(ref_match.group(2)))
        else:
            cleaned = strip_inline_code(line)
            targets.extend(extract_inline_targets(cleaned))

        for target in targets:
            if not target or is_external(target):
                continue
            resolved = resolve_relative_target(root, md_file, target)
            if resolved is None:
                continue
            checked += 1
            if not resolved.exists():
                violations.append(
                    f"{rel_file}:{lineno}: broken relative link `{target}` "
                    f"(resolved to `{resolved}`)"
                )

    return checked, violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (defaults to script parent's parent).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    files = collect_markdown_files(root)
    total_links = 0
    all_violations: list[str] = []
    for md_file in files:
        checked, violations = check_file(root, md_file)
        total_links += checked
        all_violations.extend(violations)

    if all_violations:
        for violation in all_violations:
            print(f"ERROR: {violation}", file=sys.stderr)
        print(
            f"docs link check failed: {len(all_violations)} broken link(s) across {len(files)} files",
            file=sys.stderr,
        )
        return 1

    print(f"docs link check passed: {len(files)} files scanned, {total_links} relative links verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
