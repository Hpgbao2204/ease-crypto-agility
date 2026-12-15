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


RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(10)), *(f"lpt{i}" for i in range(10))}


def extract(mirror: Path, rev: str, dest: Path) -> int:
    """Extract a revision with `git archive`, skipping names Windows cannot store (e.g. aux.rs). Returns skipped count."""
    import io
    import tarfile
    data = subprocess.run(["git", "-c", "core.protectNTFS=false", "archive", "--format=tar", rev], cwd=mirror,
                          capture_output=True, check=True).stdout
    skipped = 0
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        members = []
        for m in tf.getmembers():
            if any(part.split(".")[0].lower() in RESERVED for part in m.name.split("/")):
                skipped += 1
                continue
            members.append(m)
        dest.mkdir(parents=True, exist_ok=True)
        tf.extractall(dest, members=members, filter="data")
    return skipped


def checkout(c: Client, rev: str | None = None, name: str | None = None) -> Path:
    """Source tree of the pinned tag (or of another revision): a worktree, or an archive extraction as fallback."""
    mirror = DATA / "mirrors" / f"{c.id}.git"
    rev = rev or c.tag
    wt = c.path if name is None else DATA / "snapshots" / c.id / name
    if wt.exists() and any(wt.iterdir()):
        return wt
    wt.parent.mkdir(parents=True, exist_ok=True)
    git("worktree", "prune", cwd=mirror, check=False)
    try:
        git("-c", "core.longpaths=true", "worktree", "add", "--detach", "--force", str(wt), rev, cwd=mirror)
    except RuntimeError:
        import shutil
        shutil.rmtree(wt, ignore_errors=True)
        git("worktree", "prune", cwd=mirror, check=False)
        n = extract(mirror, rev, wt)
        (wt / ".cascan-extracted").write_text(f"{rev}\nskipped {n} reserved paths\n")
    return wt


def commit_count(c: Client, rev: str | None = None) -> int:
    return int(git("rev-list", "--count", rev or c.tag, cwd=DATA / "mirrors" / f"{c.id}.git").strip())


def tag_date(c: Client) -> str:
    return git("log", "-1", "--format=%cI", c.tag, cwd=DATA / "mirrors" / f"{c.id}.git").strip()
