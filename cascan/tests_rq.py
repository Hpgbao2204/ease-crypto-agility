"""Statistical analysis of RQ1 (spread) and RQ2 (agility). The unit of analysis is a client-role or client-algorithm
pair, never a single call site, because the sites of one client are not independent."""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
import yaml
from scipy import stats as st

from . import stats
from .agility import LAMBDAS
from .config import OUT, ROOT
from .config import read_csvs as _csvs

MIN_SITES = 3       # client-role cells with fewer sites are shown but not tested


def run() -> dict:
    res: dict = {}
    sp = _csvs("agility/*.spread.csv")
    if len(sp):
        sp = sp[~sp["alg"].str.endswith("-abstract")].assign(Lambda=lambda d: d["Lambda"].astype(float), H=lambda d: d["H"].astype(float))
        multi = sp[sp["n_sites"].astype(int) >= MIN_SITES]
        rho, p = st.spearmanr(multi["H"], multi["Lambda"])
        res["rq1"] = {"pairs": len(sp), "pairs_tested": len(multi), "algorithms_per_client": sp.groupby("client")["alg"].nunique().describe()[
            ["min", "50%", "max"]].to_dict(), "median_H": float(multi["H"].median()), "H_vs_Lambda": {
            "rho": float(rho), "p": float(p), "ci95": stats.cluster_bootstrap(multi, "client", lambda g: st.spearmanr(g["H"], g["Lambda"])[0])},
            "files_by_family": stats.kruskal_dunn(multi.assign(n_files=multi["n_files"].astype(float)), "n_files", "family")}
    sc = _csvs("agility/*.scores.csv")
    if len(sc):
        sc["A"] = sc["A"].astype(float)
        mid = sc[(sc["lambda"] == 0.5) & (sc["n_sites"].astype(int) >= MIN_SITES)].copy()
        mid["hardwired"] = mid["hardwired"].astype(float)
        wide = sc[sc["n_sites"].astype(int) >= MIN_SITES].pivot_table(index=["client", "role"], columns="lambda", values="A")
        res["rq2"] = {"cells": len(mid), "median_A_by_role": mid.groupby("role")["A"].median().round(3).to_dict(),
                      "by_role": stats.kruskal_dunn(mid, "A", "role"),
                      "kendalls_w_over_lambda": stats.kendalls_w(wide[list(LAMBDAS)].to_numpy())}
        # does code-level agility follow the protocol-level identifier? sites at L2+ against iota, per client-role cell
        wire = yaml.safe_load((ROOT / "config" / "wire.yaml").read_text(encoding="utf-8"))["wire"]
        x = mid[mid["role"] != "hash"].copy()
        x["iota"] = [bool(wire[c][r]["iota"]) for c, r in zip(x["client"], x["role"])]
        a, b = 1 - x.loc[x["iota"], "hardwired"], 1 - x.loc[~x["iota"], "hardwired"]
        if len(a) >= 3 and len(b) >= 3:
            u = st.mannwhitneyu(a, b)
            res["rq2"]["code_abstraction_vs_wire_id"] = {
                "n_with_id": len(a), "n_without": len(b), "median_with_id": float(np.median(a)), "median_without": float(np.median(b)),
                "p": float(u.pvalue), "cliffs_delta": stats.cliffs_delta(a, b),
                "id_but_hardwired": sorted(f"{r.client}/{r.role}" for r in x[x["iota"] & (x["hardwired"] >= .5)].itertuples())}
    (OUT / "tests.json").write_text(json.dumps(res, indent=1))
    return res
