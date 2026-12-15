"""Accuracy of the defect tracing (RQ3), measured on commits whose authors name the commit that caused the defect.

Developers sometimes write the origin of a bug into the message of the fix ("introduced in 1a2b3c4", "regression from
#1234"). Such statements are an oracle that the authors of this study do not control. For every fix of this kind in the
histories of the clients, the tracing of `mining.Miner.origins` runs on the fix, and the result is compared with the
statement. Reverts are left out: a revert names its origin as well, but it restores the old lines and is trivial to trace.
"""
from __future__ import annotations

import json
import re

import pandas as pd

from . import mining, stats
from .config import OUT, Config

CAUSE = (r"(?:introduced|caused|broken|broke|regressed)(?:\s+\w+){0,3}?\s+(?:in|by|with|from|since)|"
         r"regression\s+(?:from|introduced\s+(?:in|by)|caused\s+by|after|since)|bug\s+(?:from|introduced\s+(?:in|by))|"
         r"fix(?:es)?\s+(?:a\s+)?(?:bug|regression|mistake|error)\s+(?:from|in|introduced\s+(?:in|by))")
REF = r"(?:commit\s+|pr\s+|pull\s+request\s+)?[(\[`]*(?:(?P<sha>[0-9a-f]{7,40})\b|(?:[\w./:\-]*/pull/|[\w./\-]*#)(?P<pr>\d+))"
STATED = re.compile(rf"\b(?:{CAUSE})\s+{REF}", re.I)
SKIP = re.compile(r"^revert\b|this reverts commit|^merge\b|^backport\b|cherry.?pick", re.I)


def statements(m: mining.Miner) -> list[dict]:
    """(fix, commits that its message names as the cause)"""
    by_pr: dict[str, set] = {}
    for x in m.plain:
        p = mining._pr(x)
        if p:
            by_pr.setdefault(p, set()).add(x["sha"])
    for x in m.merges:
        p = mining._pr(x)
        if p:
            by_pr.setdefault(p, set()).update(m.branch(x))
    shas = {s[:7]: s for s in m.by_sha}
    out = []
    for x in m.plain:
        text = x["subject"] + "\n" + x["body"]
        if SKIP.search(x["subject"]) or SKIP.search(x["body"][:200]):
            continue
        cause = set()
        for r in STATED.finditer(text):
            if not mining.FIX.search(text):
                continue
            if r.group("sha"):
                s = shas.get(r.group("sha")[:7].lower())
                if s and s.startswith(r.group("sha").lower()):
                    cause.add(s)
            elif r.group("pr") != mining._pr(x):
                cause |= by_pr.get(r.group("pr"), set())
        cause = {s for s in cause if s != x["sha"] and m.by_sha[s]["dt"] < x["dt"]}
        if cause:
            out.append({"client": m.c.id, "fix": x["sha"], "subject": x["subject"], "stated": cause,
                        "quote": " ".join(next(STATED.finditer(text)).group(0).split())})
    return out


def run(cfg: Config, ids=(), log=print) -> dict:
    rows = []
    for c in cfg.clients:
        if ids and c.id not in ids:
            continue
        m = mining.Miner(c, cfg)
        st = statements(m)
        for s in st:
            got = m.origins(s["fix"])
            want = {x[:10] for x in s["stated"]}
            rows.append({"client": c.id, "fix": s["fix"], "subject": s["subject"], "quote": s["quote"], "stated": " ".join(sorted(want)),
                         "traced": len(got), "traceable": bool(got), "hit": bool(got & want), "correct": len(got & want)})
        log(f"szz {c.id}: {len(st)} statements", flush=True)
    d = pd.DataFrame(rows)
    (OUT / "oracle").mkdir(parents=True, exist_ok=True)
    d.to_csv(OUT / "oracle" / "szz.csv", index=False)
    t = d[d["traceable"]]
    res = {"statements": len(d), "clients": int(d["client"].nunique()), "fix_removes_source_lines": len(t),
           "recall": float(d["hit"].mean()), "recall_traceable": float(t["hit"].mean()),
           "precision": float(t["correct"].sum() / t["traced"].sum()),
           "recall_ci95": stats.cluster_bootstrap(d, "client", lambda g: g["hit"].mean()),
           "by_client": d.groupby("client")["hit"].agg(["size", "mean"]).round(3).reset_index().to_dict("records")}
    (OUT / "oracle" / "szz.json").write_text(json.dumps(res, indent=1))
    return res
