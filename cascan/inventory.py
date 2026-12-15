"""Stage 2 (Algorithm 1): crypto dependency graph G_c and inventory I_c.

Input: a call-graph edge list (Go front-end or tree-sitter front-end) and the client's function table.
1. Direct uses: edges u -> k where k matches the catalog K.
2. Wrappers: client functions in a crypto path (catalog `wrapper_path`) that call K directly, closed under calls from
   other functions in crypto paths. Calls into a wrapper from outside crypto paths are crypto sites with omega = 1.
   (Go client packages listed in K, such as cometbft/crypto/ed25519, are wrappers by construction.)
3. Role attribution rho(s): roles of the nearest anchors (minimal call distance; ties kept). Sites no anchor reaches
   stay unattributed and are reported.
"""
from __future__ import annotations

import json
from collections import defaultdict, deque
from pathlib import Path

import pandas as pd

from . import catalog as K
from .config import OUT


def _jsonl(path: Path):
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            yield json.loads(line)


def _fn_file(fn: str, fn_files: dict) -> str:
    return fn_files.get(fn, "")


def build(client: str, lang: str, edges_path: Path, fns_path: Path, prefix: str, keep=lambda p: True,
          anchor_client: str | None = None):
    cat = K.load()
    anchor_client = anchor_client or client
    fn_files = {f["fn"]: f["file"] for f in _jsonl(fns_path)} if fns_path.exists() else {}
    succ = defaultdict(set)
    nodes = set()
    direct = []          # (u, k, alg, file, line, dyn, iface)
    internal_calls = []  # (u, v, file, line, dyn)
    n_edges = n_dyn = 0
    for e in _jsonl(edges_path):
        u, v = e["caller"], e["callee"]
        nodes.add(u)
        n_edges += 1
        n_dyn += bool(e["dyn"])
        a = cat.match(lang, v)
        if a is not None:
            direct.append((u, v, a, e["file"], e["line"], bool(e["dyn"]), e.get("iface", "")))
        if (prefix in v):
            succ[u].add(v)
            nodes.add(v)
            internal_calls.append((u, v, e["file"], e["line"], bool(e["dyn"])))

    def path_of(fn):
        f = _fn_file(fn, fn_files)
        return f or fn

    def in_crypto_path(fn):
        return bool(cat.wrapper_path.search(path_of(fn))) or (lang == "go" and cat.in_catalog_pkg("go", fn))

    # wrappers: direct users inside crypto paths, closed under callers inside crypto paths
    walgs = defaultdict(set)
    for u, v, a, *_ in direct:
        if in_crypto_path(u):
            walgs[u].add(a)
    pred = defaultdict(set)
    for u, v, *_ in internal_calls:
        pred[v].add(u)
    q = deque(walgs)
    while q:
        w = q.popleft()
        for u in pred.get(w, ()):
            if in_crypto_path(u) and not walgs[u] >= walgs[w]:
                walgs[u] |= walgs[w]
                q.append(u)
    # Go: callees inside client crypto packages are wrappers even if their own library calls are not catalogued
    for u, v, a, *_ in direct:
        if (prefix in v):
            walgs.setdefault(v, set()).add(a)

    rows = []
    for u, v, a, f, line, dyn, iface in direct:
        if u in walgs:
            continue  # implementation inside a wrapper
        rows.append(dict(fn=u, api=v, alg=a, file=f, line=line, dyn=dyn, iface=iface, omega=(prefix in v)))
    for u, v, f, line, dyn in internal_calls:
        if v in walgs and u not in walgs:
            for a in walgs[v]:
                rows.append(dict(fn=u, api=v, alg=a, file=f, line=line, dyn=dyn, iface="", omega=True))

    # role attribution by nearest anchor
    dist = {}
    for r in K.ROLES:
        seeds = [n for n in nodes if r in cat.roles_of(anchor_client, n)]
        d = {n: 0 for n in seeds}
        dq = deque(seeds)
        while dq:
            x = dq.popleft()
            for y in succ.get(x, ()):
                if y not in d:
                    d[y] = d[x] + 1
                    dq.append(y)
        dist[r] = d

    def attribute(fn):
        ds = {r: dist[r][fn] for r in K.ROLES if fn in dist[r]}
        if not ds:
            return ""
        m = min(ds.values())
        return ",".join(r for r in K.ROLES if ds.get(r) == m)

    df = pd.DataFrame(rows, columns=["fn", "api", "alg", "file", "line", "dyn", "iface", "omega"])
    df = df[df["file"].map(lambda p: bool(p) and ":" not in p and not p.startswith("/") and keep(p))]
    if len(df):
        df = df.groupby(["fn", "alg", "file", "line"], as_index=False).agg(
            api=("api", lambda s: "|".join(sorted(set(s)))[:300]), dyn=("dyn", "max"), iface=("iface", "first"),
            omega=("omega", "max"), n_targets=("api", "nunique"))
        df["roles"] = df["fn"].map(attribute)
        df["reach"] = df["fn"].map(lambda f: ",".join(r for r in K.ROLES if f in dist[r]))
        df["module"] = df["file"].map(lambda p: p.rsplit("/", 1)[0] if "/" in p else ".")
        df["family"] = df["alg"].map(lambda a: cat.algorithms[a]["family"])
        df["qv"] = df["alg"].map(lambda a: cat.algorithms[a]["qv"])
    df.insert(0, "client", client)
    stats = {"client": client, "lang": lang, "V": len(nodes), "E": n_edges, "E_dyn": n_dyn,
             "direct_edges": len(direct), "wrappers": len(walgs), "sites": len(df),
             "unattributed": int((df["roles"] == "").sum()) if len(df) else 0,
             "anchors": {r: sum(1 for n in nodes if r in cat.roles_of(anchor_client, n)) for r in K.ROLES}}
    (OUT / "inventory").mkdir(parents=True, exist_ok=True)
    df.to_csv(OUT / "inventory" / f"{client}.csv", index=False)
    pd.DataFrame([{"fn": w, "algs": ",".join(sorted(a)), "file": _fn_file(w, fn_files)} for w, a in walgs.items()]) \
        .to_csv(OUT / "inventory" / f"{client}.wrappers.csv", index=False)
    (OUT / "inventory" / f"{client}.stats.json").write_text(json.dumps(stats, indent=1))
    return df, stats
