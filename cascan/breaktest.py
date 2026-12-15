"""Break test (RQ2): does the agility level of a call site predict what the compiler rejects when its algorithm goes away?

`frontends/gobreak` deletes the declarations of one algorithm from the client and its dependencies and lets the Go type
checker, the one the compiler uses, check every dependent package again. The calling function of a site *breaks* if the
checker rejects a line of it. Sites at L0 and L1 bind their algorithm in code, so they should break; sites at L2 to L4
reach it through a neutral interface, so they should survive. Only sites whose algorithms K names are tested, once per
algorithm of the site. The test covers the Go clients: the other compilers stop before they report all rejected lines.
"""
from __future__ import annotations

import json
import os
import subprocess
from collections import defaultdict

import numpy as np
import pandas as pd
from scipy import stats as st

from . import analyze, stats
from . import catalog as K
from .config import OUT, ROOT, Client, Config

D = OUT / "breaktest"
TOOL = ROOT / "frontends" / "gobreak" / ("gobreak.exe" if os.name == "nt" else "gobreak")


def rejected(c: Client) -> list[dict]:
    D.mkdir(parents=True, exist_ok=True)
    rules = D / "rules.json"
    rules.write_text(json.dumps([[rx.pattern, a] for rx, a in K.load().rules["go"]]))
    with open(D / f"{c.id}.errors.jsonl", "w", encoding="utf-8") as fh, open(D / f"{c.id}.log", "w", encoding="utf-8") as lo:
        subprocess.run([str(TOOL), "-dir", str(c.path), "-prefix", analyze.go_module_path(c.path), "-rules", str(rules)],
                       stdout=fh, stderr=lo, check=True)
    return [json.loads(x) for x in open(D / f"{c.id}.errors.jsonl", encoding="utf-8")]


def client(c: Client) -> pd.DataFrame:
    errs = defaultdict(list)
    for e in rejected(c):
        errs[(e["alg"], e["file"])].append(e["line"])
    fns = {}
    for line in open(OUT / "cg" / f"{c.id}.fn.jsonl", encoding="utf-8"):
        f = json.loads(line)
        fns[f["fn"]] = f
    sites = pd.read_csv(OUT / "agility" / f"{c.id}.sites.csv", keep_default_na=False)
    rows = []
    for s in sites.itertuples(index=False):
        f = fns.get(s.fn, {"line": s.line, "end": s.line})
        for a in str(s.alg).split("|"):
            if a.endswith("-abstract"):
                continue
            hit = errs.get((a, s.file), ())
            rows.append({"client": c.id, "file": s.file, "line": s.line, "fn": s.fn, "alg": a, "family": s.family, "level": int(s.level),
                         "tau": s.tau, "delta": s.delta, "breaks": any(f["line"] <= x <= f["end"] for x in hit)})
    return pd.DataFrame(rows)


def run(cfg: Config, ids=()) -> dict:
    cs = [c for c in cfg.clients if c.lang == "go" and (not ids or c.id in ids)]
    d = pd.concat([client(c) for c in cs], ignore_index=True)
    d.to_csv(D / "sites.csv", index=False)
    d["bound"] = d["level"] <= 1
    tab = lambda g: {"bound_breaks": int((g["bound"] & g["breaks"]).sum()), "bound_survives": int((g["bound"] & ~g["breaks"]).sum()),
                     "neutral_breaks": int((~g["bound"] & g["breaks"]).sum()), "neutral_survives": int((~g["bound"] & ~g["breaks"]).sum())}
    res = {"pairs": len(d), **tab(d), "agreement": float((d["bound"] == d["breaks"]).mean()),
           "share_breaking_by_level": d.groupby("level")["breaks"].agg(["mean", "size"]).round(3).reset_index().to_dict("records"),
           "by_client": {k: {**tab(g), "agreement": round(float((g["bound"] == g["breaks"]).mean()), 3)} for k, g in d.groupby("client")},
           "asymmetric_only": tab(d[d["family"].isin(["sig", "kem"])])}
    if d["level"].nunique() > 1 and d["breaks"].nunique() > 1:
        rho, p = st.spearmanr(d["level"], d["breaks"].astype(int))
        res["rho_level_breaks"] = {"rho": float(rho), "ci95": stats.cluster_bootstrap(
            d, "client", lambda g: st.spearmanr(g["level"], g["breaks"].astype(int))[0] if g["breaks"].nunique() > 1 else np.nan)}
    (D / "summary.json").write_text(json.dumps(res, indent=1))
    return res
