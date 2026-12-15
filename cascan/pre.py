"""Pre-event snapshots (RQ3): inventory and agility of the source tree right before an event starts.

The snapshot is the main branch right before it receives the event's earliest commit. The parent of that commit itself
would be wrong for side branches and for libraries that a client imports as a squashed subtree, because such a commit
has the library's own history as its ancestor. Histories that were imported as a whole long after they were written
(monorepo merges) keep the parent of the commit. The tree is extracted with `git archive`, analysed like a pinned
release, and deleted. Go trees from before Go modules cannot be loaded and are recorded as failed. Every specification event is analysed; library events too unless `max_library` caps them per
client with a seeded random draw, never by recency.
"""
from __future__ import annotations

import shutil
import subprocess
import traceback
from functools import lru_cache

import pandas as pd

from . import agility, analyze, pq, repos
from .config import DATA, OUT, Config


IMPORT_DAYS = 365      # a commit that reaches the main branch later than this belongs to an imported history


def _git(mirror, *args) -> str:
    return subprocess.run(["git", *args], cwd=mirror, capture_output=True, text=True, check=True, encoding="utf-8", errors="replace").stdout.strip()


@lru_cache(maxsize=None)
def _mainline(mirror, tag: str) -> tuple[str, ...]:
    return tuple(reversed(_git(mirror, "rev-list", "--first-parent", tag).split()))


def base_revision(mirror, tag: str, commit: str) -> str:
    """Last commit of the main branch (first-parent chain of the tag) that does not contain `commit`."""
    line = _mainline(mirror, tag)
    contains = lambda c: subprocess.run(["git", "merge-base", "--is-ancestor", commit, c], cwd=mirror).returncode == 0
    lo, hi = 0, len(line) - 1           # invariant: line[hi] contains the commit; containment is monotone
    while lo < hi:
        mid = (lo + hi) // 2
        lo, hi = (lo, mid) if contains(line[mid]) else (mid + 1, hi)
    if lo == 0:
        return f"{commit}^"
    when = lambda c: int(_git(mirror, "log", "-1", "--format=%ct", c))
    size = lambda c: len(_git(mirror, "ls-tree", "-r", "--name-only", c).splitlines())
    base = line[lo - 1]
    imported = when(line[lo]) - when(commit) > IMPORT_DAYS * 86400 or 2 * size(base) < size(f"{commit}^")
    return f"{commit}^" if imported else base


def select(ev: pd.DataFrame, max_library: int | None, seed: int = 20270615) -> pd.DataFrame:
    if max_library is None or ev.empty:
        return ev
    lib = ev[ev["origin"] == "library"].sample(frac=1.0, random_state=seed).groupby("client").head(max_library)
    return pd.concat([ev[ev["origin"] == "spec"], lib]).sort_values("event_id")


def run(cfg: Config, max_library: int | None = None, cgo: bool = False, keep: bool = False, log=print) -> pd.DataFrame:
    ev = select(pq.events_table(), max_library)
    if ev.empty:
        log("pre-event: no events")
        return pd.DataFrame()
    path = OUT / "pre_event" / "features.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    old = pd.read_csv(path) if path.exists() else pd.DataFrame(columns=["key", "client", "first_commit", "status"])
    done = {(r.client, r.first_commit, r.family, r.role if isinstance(r.role, str) else "") for r in old.itertuples()
            if str(r.status) == "ok"} if len(old) else set()
    rows = old[old["status"] == "ok"].to_dict("records") if len(old) else []
    for i, e in enumerate(ev.itertuples(index=False), 1):
        first = e.commits.split()[0]
        if (e.client, first, e.family, e.role) in done:
            continue
        c = cfg.get(e.client)
        cid = f"{e.client}@{first[:12]}"
        dest = DATA / "snapshots" / cid.replace("@", "-")
        row = {"event_id": e.event_id, "client": e.client, "key": e.key, "family": e.family, "role": e.role, "first_commit": first}
        try:
            sites_csv = OUT / "agility" / f"{cid}.sites.csv"
            if not sites_csv.exists():        # two events may start from the same commit
                shutil.rmtree(dest, ignore_errors=True)
                mirror = DATA / "mirrors" / f"{c.id}.git"
                row["base"] = base_revision(mirror, c.tag, first)
                repos.extract(mirror, row["base"], dest)
                if c.lang == "go" and not (dest / "go.mod").exists():
                    raise RuntimeError("no go.mod: source tree predates Go modules")
                st = analyze.analyze(c, cfg, root=dest, cid=cid, cgo=cgo)
                row.update(cg_seconds=st.get("cg_seconds"), ill_typed_pkgs=st.get("ill_typed_pkgs"), functions=st.get("V"))
            sites = pd.read_csv(sites_csv, keep_default_na=False) if sites_csv.exists() and sites_csv.stat().st_size > 2 else pd.DataFrame()
            row.update(agility.features(sites, e.family, e.role), status="ok")
            log(f"pre-event {i}/{len(ev)} {e.event_id} {e.key}: {row['n_sites']} sites, A={row['A']:.2f}", flush=True)
        except Exception as ex:
            row["status"] = f"failed: {type(ex).__name__}: {ex}"[:200]
            log(f"pre-event {i}/{len(ev)} {e.event_id}: FAILED {ex}", flush=True)
            traceback.print_exc()
        finally:
            if not keep:
                shutil.rmtree(dest, ignore_errors=True)
                for f in (OUT / "cg").glob(f"{cid}.*.jsonl"):
                    f.unlink()
        rows.append(row)
        pd.DataFrame(rows).to_csv(path, index=False)
    return pd.read_csv(path) if path.exists() else pd.DataFrame(rows)
