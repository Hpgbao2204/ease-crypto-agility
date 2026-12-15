"""Stage 2 (Algorithm 1): crypto dependency graph G_c and inventory I_c from a call-graph edge list.

A crypto site is a call edge (u -> k) whose callee k matches the catalog; the site lives in function u at file:line.
Role attribution: rho(s) = {r | some anchor of r reaches u}. Reachability runs forward from all anchors of a role
over client-internal edges, so each role costs one BFS over G_c.
"""
from __future__ import annotations

import json
from collections import defaultdict, deque
from pathlib import Path

import pandas as pd

from . import catalog as K
from .config import OUT


def load_edges(path: Path):
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            yield json.loads(line)


def build(client: str, lang: str, edges_path: Path, prefix: str, keep=lambda path: True) -> tuple[pd.DataFrame, dict]:
    cat = K.load()
    succ = defaultdict(set)
    nodes, sites = set(), []
    n_edges = n_dyn = 0
    for e in load_edges(edges_path):
        u, v = e["caller"], e["callee"]
        nodes.add(u)
        n_edges += 1
        n_dyn += e["dyn"]
        a = cat.match(lang, v)
        if a is not None:
            # a call made inside a catalogued package is the implementation of a wrapper, not a use site
            wrapper_impl = cat.match(lang, u) is not None or cat.in_catalog_pkg(lang, u)
            sites.append({"fn": u, "api": v, "alg": a, "file": e["file"], "line": e["line"],
                          "dyn": e["dyn"], "iface": e.get("iface", ""), "impl": wrapper_impl})
        if prefix in v:  # client-internal edge: keep for reachability
            succ[u].add(v)
            nodes.add(v)

    # anchors per role, then forward BFS recording the call distance from the nearest anchor of that role
    dist = {}
    for r in K.ROLES:
        seeds = [n for n in nodes if r in cat.roles_of(client, n)]
        d = {n: 0 for n in seeds}
        q = deque(seeds)
        while q:
            x = q.popleft()
            for y in succ.get(x, ()):
                if y not in d:
                    d[y] = d[x] + 1
                    q.append(y)
        dist[r] = d

    def attribute(f: str) -> str:
        """rho(s): roles whose anchors reach f, restricted to the nearest ones (ties kept)."""
        ds = {r: dist[r][f] for r in K.ROLES if f in dist[r]}
        if not ds:
            return ""
        m = min(ds.values())
        return ",".join(r for r in K.ROLES if ds.get(r) == m)
    df = pd.DataFrame(sites)
    if not df.empty:
        # collapse duplicate edges (same site reached via several dispatch targets)
        impl = df[df["impl"]]
        stats_impl = len(impl)
        df = df[~df["impl"] & df["file"].map(lambda f: f != "" and ":" not in f and not f.startswith("/") and keep(f))]
        df = df.groupby(["fn", "alg", "file", "line"], as_index=False).agg(
            api=("api", lambda s: "|".join(sorted(set(s)))), dyn=("dyn", "max"), iface=("iface", "first"),
            n_targets=("api", "nunique"))
        df["roles"] = df["fn"].map(attribute)
        df["reach"] = df["fn"].map(lambda f: ",".join(r for r in K.ROLES if f in dist[r]))
        df["module"] = df["file"].map(lambda p: "/".join(p.split("/")[:-1]) or ".")
        df.insert(0, "client", client)
    stats = {"impl_edges": stats_impl if len(sites) else 0, "client": client, "V": len(nodes), "E": n_edges, "E_dyn": n_dyn, "sites": len(df),
             "unattributed": int((df["roles"] == "").sum()) if len(df) else 0,
             "anchors": {r: sum(1 for n in nodes if r in cat.roles_of(client, n)) for r in K.ROLES}}
    (OUT / "inventory").mkdir(parents=True, exist_ok=True)
    df.to_csv(OUT / "inventory" / f"{client}.csv", index=False)
    return df, stats
