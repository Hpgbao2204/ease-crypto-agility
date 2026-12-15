"""How far the two inputs that no compiler can check move the results of RQ2.

roles   rho(s) depends on the anchor patterns of config/catalog.yaml. Every pattern is dropped in turn, the sites are
        attributed again, and the share of sites with another role and the change of A(c, r) are reported.
iota    the wire identifier is read from specifications (config/wire.yaml). Every value is flipped in turn, for the
        clients that share it, and the change of A(c, r) and of the order of all cells is reported.
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
from scipy import stats as st

from . import agility, inventory
from . import catalog as K
from .config import OUT, Config


def _sites(cfg: Config) -> dict[str, pd.DataFrame]:
    out = {}
    for c in cfg.clients:
        f = OUT / "agility" / f"{c.id}.sites.csv"
        if f.exists() and f.stat().st_size > 2:
            d = pd.read_csv(f, keep_default_na=False)
            for col in ("tau", "delta", "gamma", "iota", "omega", "qv"):
                d[col] = d[col].astype(str).str.lower() == "true"
            out[c.id] = d
    return out


def _cells(sites: pd.DataFrame) -> pd.Series:
    s = agility.scores(sites, lambdas=(0.5,))
    return s[s["n_sites"] >= 3].set_index(["client", "role"])["A"] if len(s) else pd.Series(dtype=float)


def roles(cfg: Config, sites: dict) -> list[dict]:
    cat, rows = K.load(), []
    for c in cfg.clients:
        if c.id not in sites:
            continue
        d, succ, nodes = sites[c.id], {}, set()
        for e in inventory._jsonl(OUT / "cg" / f"{c.id}.edges.jsonl"):
            nodes.add(e["caller"])
            if not e["callee"].startswith(("ext:", "(ext:")):
                succ.setdefault(e["caller"], set()).add(e["callee"])
                nodes.add(e["callee"])
        names = {n: n.replace("*", "") for n in nodes}
        seeds = {r: [{n for n, x in names.items() if rx.search(x)} for rx in rxs] for r, rxs in cat.anchors[c.id].items()}
        dist = {r: inventory.distances(succ, set().union(*s)) for r, s in seeds.items()}
        before = d["fn"].map(lambda f: inventory.nearest(dist, f))
        base = _cells(d.assign(roles=before))
        for r, ss in seeds.items():
            for i, rx in enumerate(cat.anchors[c.id][r]):
                alt = {**dist, r: inventory.distances(succ, set().union(*(s for j, s in enumerate(ss) if j != i)))}
                after = d["fn"].map(lambda f: inventory.nearest(alt, f))
                x = pd.concat([base, _cells(d.assign(roles=after))], axis=1).dropna()
                rows.append({"client": c.id, "role": r, "dropped": rx.pattern, "sites": len(d), "changed": float((before != after).mean()),
                             "max_dA": float((x.iloc[:, 0] - x.iloc[:, 1]).abs().max()) if len(x) else 0.0})
    return rows


def iota(cfg: Config, sites: dict) -> list[dict]:
    if not sites:
        return []
    base = pd.concat([_cells(d) for d in sites.values()])
    facts: dict = {}                # one specification fact -> clients that share it
    for client, t in agility.wire_table().items():
        for role, v in t.items():
            if client in sites and v["source"] != "-":
                facts.setdefault((role, v["why"], v["iota"]), []).append(client)
    rows = []
    for (role, why, val), clients in facts.items():
        alt = []
        for cid, d in sites.items():
            if cid in clients:
                hit = d["roles"].str.split(",").map(lambda r: role in r) & ((d["family"] != "hash") | (role == "vm"))
                d = d.assign(iota=d["iota"].where(~hit, not val))
                d["level"] = [agility.level(*x) for x in zip(d["tau"], d["delta"], d["gamma"], d["iota"], d["omega"])]
            alt.append(_cells(d))
        x = pd.concat([base, pd.concat(alt)], axis=1).dropna()
        rows.append({"role": role, "clients": ",".join(clients), "iota": val, "why": why, "max_dA": float((x.iloc[:, 0] - x.iloc[:, 1]).abs().max()),
                     "kendall_tau": float(st.kendalltau(x.iloc[:, 0], x.iloc[:, 1])[0])})
    return rows


def run(cfg: Config) -> dict:
    s = _sites(cfg)
    r, i = pd.DataFrame(roles(cfg, s)), pd.DataFrame(iota(cfg, s))
    d = OUT / "sensitivity"
    d.mkdir(parents=True, exist_ok=True)
    r.to_csv(d / "roles.csv", index=False)
    i.to_csv(d / "iota.csv", index=False)
    res = {"roles": {"patterns": len(r), "median_changed": float(r["changed"].median()), "q90_changed": float(r["changed"].quantile(.9)),
                     "max_changed": float(r["changed"].max()), "median_max_dA": float(r["max_dA"].median()), "q90_max_dA": float(r["max_dA"].quantile(.9))},
           "iota": {"facts": len(i), "median_max_dA": float(i["max_dA"].median()), "max_dA": float(i["max_dA"].max()),
                    "min_kendall_tau": float(np.nanmin(i["kendall_tau"]))}}
    (d / "summary.json").write_text(json.dumps(res, indent=1))
    return res
