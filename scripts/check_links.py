#!/usr/bin/env python3
"""Check relative links in repository Markdown files."""

from __future__ import annotations

import re
import subprocess
import sys
import urllib.parse
from pathlib import Path

LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")

SKIP_PREFIXES = (
    "#",
    "http://",
    "https://",
    "mailto:",
    "tel:",
    "data:",
)

SKIP_DIRS = {".git", ".venv", "node_modules"}


def markdown_files(root: Path) -> list[Path]:
    """Return tracked and untracked Markdown files below root."""
    try:
        result = subprocess.run(
            [
                "git",
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
                "--",
                "*.md",
            ],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return sorted(
            path
            for path in root.rglob("*.md")
            if path.is_file() and not any(part in SKIP_DIRS for part in path.parts)
        )

    files = []
    for name in result.stdout.split("\0"):
        if not name:
            continue
        path = root / name
        if path.is_file():
            files.append(path)
    return sorted(set(files))


def resolve_target(raw: str, source: Path, root: Path) -> Path | None:
    """Resolve a Markdown link target, or return None when it is not local."""
    target = raw.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1]
    target = target.split()[0]
    target = urllib.parse.unquote(target)

    if not target or target.startswith(SKIP_PREFIXES):
        return None

    target = target.split("#", 1)[0].split("?", 1)[0]
    if not target:
        return None

    path = Path(target)
    if target.startswith("/"):
        return (root / target.lstrip("/")).resolve()
    return (source.parent / path).resolve()


def check(root: Path) -> int:
    files = markdown_files(root)
    count = 0
    broken: list[tuple[Path, int, str]] = []

    for source in files:
        text = source.read_text(encoding="utf-8")
        for match in LINK_RE.finditer(text):
            raw = match.group(1)
            target = resolve_target(raw, source, root)
            if target is None:
                continue
            count += 1
            if not target.exists():
                line = text.count("\n", 0, match.start()) + 1
                broken.append((source.relative_to(root), line, raw.strip()))

    print(f"Checked {count} relative links in {len(files)} Markdown files.")
    if not broken:
        print("All relative links resolve.")
        return 0

    print("Broken relative links:", file=sys.stderr)
    for source, line, target in broken:
        print(f"  {source}:{line}: {target}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    repository_root = Path(__file__).resolve().parents[1]
    sys.exit(check(repository_root))
