"""Pre-event snapshots (RQ3): inventory and agility of the source tree right before an event starts.

The snapshot is the first parent of the event's earliest commit, extracted with `git archive`, analysed like a pinned
release, and deleted. Every specification event is analysed; library events too unless `max_library` caps them per
client with a seeded random draw, never by recency.
"""
from __future__ import annotations

import shutil
import traceback

import pandas as pd

from . import agility, analyze, pq, repos
from .config import DATA, OUT, Config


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
                repos.extract(DATA / "mirrors" / f"{c.id}.git", f"{first}^", dest)
                st = analyze.analyze(c, cfg, root=dest, cid=cid, cgo=cgo)
                row.update(cg_seconds=st.get("cg_seconds"), ill_typed_pkgs=st.get("ill_typed_pkgs"), functions=st.get("V"))
            sites = pd.read_csv(sites_csv, keep_default_na=False) if sites_csv.stat().st_size > 2 else pd.DataFrame()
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
