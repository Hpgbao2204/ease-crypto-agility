"""Cloning subjects with full history and checking out the pinned release in a separate worktree."""
from __future__ import annotations

import subprocess
from pathlib import Path

from .config import DATA, Client


def git(*args: str, cwd: Path | None = None, check: bool = True) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed in {cwd}: {r.stderr.strip()}")
    return r.stdout


def fetch(c: Client) -> Path:
    """Full (non-shallow) clone: history mining and SZZ need every commit and blob."""
    mirror = DATA / "mirrors" / f"{c.id}.git"
    if not mirror.exists():
        mirror.parent.mkdir(parents=True, exist_ok=True)
        git("clone", "--bare", "--quiet", c.url, str(mirror))
    else:
        git("fetch", "--quiet", "--tags", "origin", "+refs/heads/*:refs/heads/*", cwd=mirror)
    return mirror


def checkout(c: Client, rev: str | None = None, name: str | None = None) -> Path:
    """Worktree of the pinned tag (or of another revision, used for pre-event snapshots)."""
    mirror = DATA / "mirrors" / f"{c.id}.git"
    rev = rev or c.tag
    wt = c.path if name is None else DATA / "snapshots" / c.id / name
    if not wt.exists():
        wt.parent.mkdir(parents=True, exist_ok=True)
        git("-c", "core.longpaths=true", "worktree", "add", "--detach", "--force", str(wt), rev, cwd=mirror)
    return wt


def commit_count(c: Client, rev: str | None = None) -> int:
    return int(git("rev-list", "--count", rev or c.tag, cwd=DATA / "mirrors" / f"{c.id}.git").strip())


def tag_date(c: Client) -> str:
    return git("log", "-1", "--format=%cI", c.tag, cwd=DATA / "mirrors" / f"{c.id}.git").strip()
