"""Stage 2 (Algorithm 1): crypto dependency graph G_c and inventory I_c.

A crypto site is one call expression in client code that performs a cryptographic operation (key generation, signing,
verification, hashing, key agreement, encryption, key derivation; see catalog.OPERATIONS). Accessors,
checks, and encodings of key types are not sites. A call that may dispatch to several algorithms is one site with the
set of these algorithms.

1. Direct uses: edges u -> k where k matches the catalog K and denotes an operation of the algorithm's family.
2. Providers: client functions in a crypto path (catalog `provider_path`) that call K, closed under calls from other
   functions in crypto paths. A call from outside into a provider function whose name denotes an operation of one of
   the provider's algorithm families is a site with omega = 1. Calls inside providers are implementation, not sites.
3. Role attribution rho(s): roles of the nearest anchors (minimal call distance; ties kept). Sites that no anchor
   reaches stay unattributed.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from functools import lru_cache
from pathlib import Path

import pandas as pd

from . import catalog as K
from .config import OUT


def _jsonl(path: Path):
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            yield json.loads(line)


# evidence required from the source text before a call on an untyped receiver counts as a signature operation
DISTINCT = re.compile(r"^(sign_(message|ecdsa\w*|schnorr\w*|prehash\w*|secure|digest\w*|hash)|try_sign_message|"
                      r"verify_(signature|ecdsa|schnorr|prehash\w*|secure|digest|strict|message|dalek|signature_sets)|"
                      r"fast_aggregate_verify\w*|aggregate_verify|recover_signer\w*|try_recover\w*|recover_from_prehash|recover_ecdsa|recover_unchecked\w*|"
                      r"hash_slow)$")
KEYISH = re.compile(r"(key|keys|keypair|pair|signer|sig|signature|signatures|signature_set|pk|sk|vk|pubkey|privkey|secret)"
                    r"(_?\d+)?(\.\d+)?(\(\))?\??$", re.I)


def distances(succ: dict, seeds) -> dict:
    """Call distance of every function that the seeds reach."""
    d = {n: 0 for n in seeds}
    dq = deque(d)
    while dq:
        x = dq.popleft()
        for y in succ.get(x, ()):
            if y not in d:
                d[y] = d[x] + 1
                dq.append(y)
    return d


def nearest(dist: dict, fn: str) -> str:
    """Roles whose anchors are nearest to `fn`, comma-separated; '' if no anchor reaches it."""
    ds = {r: dist[r][fn] for r in K.ROLES if fn in dist.get(r, ())}
    m = min(ds.values(), default=None)
    return ",".join(r for r in K.ROLES if r in ds and ds[r] == m)


def build(client: str, lang: str, edges_path: Path, fns_path: Path, prefix: str, keep=lambda p: True,
          anchor_client: str | None = None):
    cat = K.load()
    anchor_client = anchor_client or client
    fam = {a: v["family"] for a, v in cat.algorithms.items()}
    fn_files = {f["fn"]: f["file"] for f in _jsonl(fns_path)} if fns_path.exists() else {}
    succ = defaultdict(set)
    nodes = set()
    direct = []          # (u, k, alg, op, file, line, dyn, iface, owned)
    guesses = defaultdict(set)   # (u, file, line) -> {(k, alg, op, owned)} for receivers of unknown type
    internal_calls = []  # (u, v, file, line, dyn, iface)
    n_edges = n_dyn = 0
    for e in _jsonl(edges_path):
        u, v = e["caller"], e["callee"]
        nodes.add(u)
        fn_files.setdefault(u, e["file"])
        n_edges += 1
        n_dyn += bool(e["dyn"])
        internal = prefix in v and not v.startswith(("ext:", "(ext:"))
        own = internal or bool(e.get("owned"))
        m = cat.match(lang, v)
        leaf = re.split(r"::|\.", v)[-1]
        if m is None and e.get("iface") and lang == "go":
            m = cat.match(lang, f"({e['iface']}).{leaf}")
        if m is not None and m[1] in ("sign", "aggregate") and e.get("argc", 1) == 0:
            m = None         # accessor: a signing or aggregation call has at least one argument
        if m is not None:
            if e.get("guess"):
                if DISTINCT.match(leaf) or (leaf in ("sign", "verify") and KEYISH.search(e.get("recv", ""))):
                    guesses[(u, e["file"], e["line"])].add((v, *m, own))
            else:
                direct.append((u, v, *m, e["file"], e["line"], bool(e["dyn"]), e.get("iface", ""), own))
        if internal:
            succ[u].add(v)
            nodes.add(v)
            if not e.get("guess"):
                internal_calls.append((u, v, e["file"], e["line"], bool(e["dyn"]), e.get("iface", "")))
    # an untyped receiver counts only for signature operations on which every imported candidate agrees
    n_ambiguous = 0
    typed = {(u, f, line) for u, _, a, _, f, line, *_ in direct if fam[a] in ("sig", "kem", "hash")}
    for (u, f, line), c in guesses.items():
        if (u, f, line) in typed:
            continue
        c = {x for x in c if x[2] in ("sign", "verify", "aggregate", "hash")}
        concrete_only = {x for x in c if not x[1].endswith("-abstract")}
        c = concrete_only or c       # an imported trait next to one concrete type does not make the call ambiguous
        if len({x[1] for x in c}) == 1:
            k, a, op, own = sorted(c)[0]
            direct.append((u, k, a, op, f, line, False, "", own))
        elif c:
            n_ambiguous += 1

    anchored = lru_cache(maxsize=None)(lambda fn: cat.roles_of(anchor_client, fn))

    @lru_cache(maxsize=None)
    def in_provider(fn):
        if anchored(fn):
            return False     # an entry point of a protocol role is a user of cryptography, not a provider
        p = fn_files.get(fn) or fn
        return bool(cat.provider_path.search(p.rsplit("/", 1)[0] + "/" if lang == "go" else p)) or \
            (lang == "go" and cat.in_catalog_pkg("go", fn))

    provides = defaultdict(set)      # provider function -> algorithms
    for u, v, a, *_ in direct:
        if in_provider(u):
            provides[u].add(a)
        if prefix in v and not v.startswith(("ext:", "(ext:")) and in_provider(v):
            provides[v].add(a)       # Go client packages listed in K
    pred = defaultdict(set)
    for u, v, *_ in internal_calls:
        pred[v].add(u)
    q = deque(provides)
    while q:
        w = q.popleft()
        for u in pred.get(w, ()):
            if in_provider(u) and not provides[u] >= provides[w]:
                provides[u] |= provides[w]
                q.append(u)

    rows = []
    for u, v, a, op, f, line, dyn, iface, own in direct:
        if not in_provider(u):
            rows.append(dict(fn=u, api=v, alg=a, op=op, file=f, line=line, dyn=dyn, iface=iface, omega=own))
    leaf_of = lambda v: re.split(r"::|\.", v)[-1]
    named = {(u, f, line, leaf_of(v)) for u, v, _, _, f, line, *_ in direct}   # the callee itself names its algorithm in K
    for u, v, f, line, dyn, iface in internal_calls:
        if v in provides and not in_provider(u) and (u, f, line, leaf_of(v)) not in named:
            leaf = leaf_of(v)
            for family in ("sig", "kem", "sym", "kdf", "hash"):   # dominant family whose operation the name denotes
                algs = [a for a in provides[v] if fam[a] == family]
                op = K.operation(leaf, family, lang, v.startswith("(")) if algs else None
                if op and not K.CTOR.match(K._snake(leaf)):
                    rows += [dict(fn=u, api=v, alg=a, op=op, file=f, line=line, dyn=dyn, iface=iface, omega=True) for a in algs]
                    break

    # role attribution by nearest anchor
    dist = {r: distances(succ, [n for n in nodes if r in anchored(n)]) for r in K.ROLES}

    df = pd.DataFrame(rows, columns=["fn", "api", "alg", "op", "file", "line", "dyn", "iface", "omega"])
    df = df[df["file"].map(lambda p: bool(p) and ":" not in p and not p.startswith("/") and keep(p))]
    if len(df):
        rank = {"sig": 0, "kem": 1, "sym": 2, "kdf": 3, "hash": 4}
        df["family"] = df["alg"].map(fam)
        join = lambda s: "|".join(sorted(set(s)))
        concrete = lambda s: join([a for a in s if not a.endswith("-abstract")] or s)
        # one call expression and family = one site
        df = df.groupby(["fn", "file", "line", "family"], as_index=False).agg(
            alg=("alg", concrete), op=("op", join), api=("api", lambda s: join(s)[:300]), dyn=("dyn", "max"),
            abstract=("alg", lambda s: any(a.endswith("-abstract") for a in s)),
            iface=("iface", "max"), omega=("omega", "max"), n_targets=("api", "nunique"))
        df = df.sort_values("family", key=lambda s: s.map(rank)).sort_values(["file", "line"], kind="stable")
        df["roles"] = df["fn"].map(lambda f: nearest(dist, f))
        df["module"] = df["file"].map(lambda p: p.rsplit("/", 1)[0] if "/" in p else ".")
        df["qv"] = df["alg"].map(lambda s: any(cat.algorithms[a]["qv"] for a in s.split("|")))
    df.insert(0, "client", client)
    stats = {"client": client, "lang": lang, "V": len(nodes), "E": n_edges, "E_dyn": n_dyn,
             "direct_edges": len(direct), "providers": len(provides), "ambiguous_calls": n_ambiguous, "sites": len(df),
             "unattributed": int((df["roles"] == "").sum()) if len(df) else 0,
             "anchors": {r: sum(1 for n in nodes if r in anchored(n)) for r in K.ROLES}}
    (OUT / "inventory").mkdir(parents=True, exist_ok=True)
    df.to_csv(OUT / "inventory" / f"{client}.csv", index=False)
    pd.DataFrame([{"fn": w, "algs": ",".join(sorted(a)), "file": fn_files.get(w, "")} for w, a in provides.items()]) \
        .to_csv(OUT / "inventory" / f"{client}.providers.csv", index=False)
    (OUT / "inventory" / f"{client}.stats.json").write_text(json.dumps(stats, indent=1))
    return df, stats
