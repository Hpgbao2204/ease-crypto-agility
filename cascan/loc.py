"""Non-test, non-vendored source lines (non-blank, not comment-only)."""
from __future__ import annotations

import os
import re
from pathlib import Path

EXT = {
    "go": {".go"}, "rust": {".rs"}, "java": {".java"}, "csharp": {".cs"},
    "cpp": {".cpp", ".cc", ".cxx", ".h", ".hpp", ".c"},
}
LINE_COMMENT = {"go": "//", "rust": "//", "java": "//", "csharp": "//", "cpp": "//"}


def is_excluded(rel: Path, exclude_dirs, extra) -> bool:
    for p in rel.parts[:-1]:
        low = p.lower()
        if low in exclude_dirs or (low.endswith(("test", "tests")) and low != "latest") or any(t in exclude_dirs for t in re.split(r"[._\-]", low)):
            return True
    s = rel.as_posix()
    return any(s == e or s.startswith(e.rstrip("/") + "/") for e in extra)


def source_files(root: Path, lang: str, exclude_dirs, test_re, extra=()):
    exts = EXT[lang]
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if not d.startswith(".")]
        for fn in fns:
            if Path(fn).suffix not in exts or test_re.search(fn):
                continue
            p = Path(dp) / fn
            rel = p.relative_to(root)
            if not is_excluded(rel, exclude_dirs, extra):
                yield p


def count_lines(path: Path, lang: str) -> int:
    n, in_block, lc = 0, False, LINE_COMMENT[lang]
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            if in_block:
                if "*/" in s:
                    in_block = False
                    s = s.split("*/", 1)[1].strip()
                    if not s:
                        continue
                else:
                    continue
            if s.startswith(lc):
                continue
            if s.startswith("/*"):
                if "*/" not in s:
                    in_block = True
                continue
            n += 1
    return n


def kloc(root: Path, lang: str, exclude_dirs, test_re, extra=()) -> tuple[float, int]:
    files = list(source_files(root, lang, exclude_dirs, test_re, extra))
    return sum(count_lines(f, lang) for f in files) / 1000.0, len(files)


def keep_fn(cfg, client):
    """Predicate on client-relative file paths: False for tests, fixtures, generated and vendored code."""
    def keep(rel: str) -> bool:
        p = Path(rel)
        return not cfg.test_file_re.search(p.name) and not is_excluded(p, cfg.exclude_dirs, client.exclude)
    return keep
