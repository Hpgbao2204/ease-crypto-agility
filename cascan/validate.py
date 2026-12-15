"""Manual validation for RQ1-RQ3: blinded sheets for two raters, and the estimates computed from them.

Every sheet `<name>` exists once per rater (`<name>.r1.csv`, `<name>.r2.csv`); after the discussion of disagreements the
agreed labels go to `<name>.final.csv`. Predictions of the tool are kept apart in `<name>.key.csv`.

sites     source lines drawn from five strata per language: lines that the tool reports as sites with a role or without
          one, and lines that it does not report although they call a function with an operation name and arguments,
          contain another call with a cryptographic name, or only contain a cryptographic token. The weighted estimates give precision and recall of the tool and of the
          two grep baselines on the same frame. Lines inspected during development (config/dev_sites.csv) are excluded.
files     three complete files per language, read line by line, which check that the frame itself misses no site.
wire      iota per client and role, from the specifications.
refmodel  coverage of the reference model by the transaction and consensus slots.
events    the mined events; missed: commits that mention an algorithm but belong to no event; szz: traced defects.
"""
from __future__ import annotations

import glob
import json
import random
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

import numpy as np
import pandas as pd
import yaml

from . import catalog, loc, stats
from .agility import ALG_TOKEN
from .config import DATA, OUT, ROOT, Config

D = OUT / "validation"
CALL = re.compile(
    r"\b(?:\w*[Ss]ign(?:_\w+|[A-Z]\w*)?|\w*[Vv]erify\w*|\w*[Rr]ecover\w*|\w*[Aa]ggregate\w*|\w*[Kk]eccak\w*|\w*[Ss][Hh][Aa]_?\d+\w*|"
    r"\w*[Bb]lake\w*|\w*[Rr]ipemd\w*|[Pp]oseidon\w*|Hash\w*|hash\w*|digest|[Ss]crypt|[Pp]bkdf2\w*|\w*[Ee]ncrypt\w*|\w*[Dd]ecrypt\w*|"
    r"[Gg]enerate\w*[Kk]ey\w*|Gen\w*Key\w*|generate|secp256k1_\w+|\w*[Pp]airing\w*|\w*[Cc]ommitment\w*)\s*(?:::<[^>]*>)?\s*\(")
HIGH = re.compile(        # names that denote an operation, called with at least one argument
    r"(?:[Ss]ign(?:_\w+|[A-Z]\w*)?|[Vv]erify\w*|[Rr]ecover\w*|[Kk]eccak\w*|[Ss][Hh][Aa]_?\d+\w*|[Bb]lake\w*|[Rr]ipemd\w*|[Pp]oseidon\w*|"
    r"[Ss]crypt|[Pp]bkdf2\w*|[Ee]ncrypt\w*|[Dd]ecrypt\w*|[Pp]airing\w*)\s*(?:::<[^>]*>)?\s*\(\s*(?!\))")
CHEAP = re.compile(r"sign|verif|recover|aggreg|keccak|sha|blake|ripemd|poseidon|digest|crypt|pbkdf|key|secp|pairing|commit|generat|"
                   r"bls|blst|kzg|bn254|bn256|bn128|ed25519|sr25519|schnorr|ecdsa|ecies|x25519|p256|ellswift|tapro|tapscr", re.I)
DECL = re.compile(r"^\s*(//|/?\*|#|import\b|use\b|using\b|package\b|func\b|(pub(\([\w:]+\))? )?(async |const |unsafe )*fn\b|"
                  r"(public|private|protected|internal|static|final|override|virtual|abstract|type|struct|class|interface|trait|enum|mod)\b)")
LABELS = {
    "sites": ["is_site", "alg", "role", "tau", "delta", "gamma", "omega", "comment"],
    "files": ["site_lines", "comment"],
    "wire": ["iota", "evidence"],
    "refmodel": ["setup_id", "address_binds_id", "verify_dispatch_gated", "update", "hybrid_verify", "evidence"],
    "events": ["is_migration", "kind", "role", "comment"],
    "missed": ["is_migration", "comment"],
    "szz": ["caused_by_event", "defect_category", "comment"],
}


def _truth(s) -> str:
    s = str(s).strip().lower()
    return {"y": "yes", "1": "yes", "true": "yes", "n": "no", "0": "no", "false": "no"}.get(s, s)


def _write(name: str, df: pd.DataFrame, key: pd.DataFrame | None = None, force=False) -> str:
    D.mkdir(parents=True, exist_ok=True)
    if (D / f"{name}.r1.csv").exists() and not force:
        return f"{name}: kept (already exists)"
    for r in ("r1", "r2"):
        df.assign(**{c: "" for c in LABELS[name]}).to_csv(D / f"{name}.{r}.csv", index=False)
    if key is not None:
        key.to_csv(D / f"{name}.key.csv", index=False)
    return f"{name}: {len(df)} rows"


def _csvs(pattern):
    fs = [pd.read_csv(f, keep_default_na=False) for f in sorted(glob.glob(str(OUT / pattern))) if "@" not in f and open(f).read(2).strip()]
    fs = [f for f in fs if len(f)]
    return pd.concat(fs, ignore_index=True) if fs else pd.DataFrame()


# ---------------------------------------------------------------- frame of source lines
def frame(cfg: Config) -> pd.DataFrame:
    """One row per source line in scope that the tool reports (T) or that a grep baseline matches (B1 token, B2 call)."""
    sites = _csvs("agility/*.sites.csv")
    dev = set(map(tuple, pd.read_csv(ROOT / "config" / "dev_sites.csv").itertuples(index=False)))
    cat = catalog.load()
    rows = []
    for c in cfg.clients:
        s = sites[sites["client"] == c.id]
        tool = {k: g for k, g in s.groupby(["file", "line"])}
        files = [(f, f.relative_to(c.path).as_posix()) for f in
                 loc.source_files(c.path, c.lang, cfg.exclude_dirs, cfg.test_file_re, c.exclude)]
        files = [x for x in files if not cat.provider_path.search(x[1])]   # implementation of cryptography, not use
        with ThreadPoolExecutor(16) as ex:
            texts = list(ex.map(lambda x: x[0].read_text(encoding="utf-8", errors="replace"), files))
        for (f, rel), text in zip(files, texts):
            in_test = False
            for i, line in enumerate(text.splitlines(), 1):
                if c.lang == "rust" and line.startswith("#[cfg(test)]"):
                    in_test = True
                if in_test:
                    break
                t = tool.get((rel, i))
                b1 = b2 = False
                if len(line) < 500 and CHEAP.search(line) and not DECL.match(line):
                    code = re.sub(r"\"(?:\\.|[^\"\\])*\"|//.*$", "", line)
                    b1, b2 = bool(ALG_TOKEN.search(code)), bool(CALL.search(code))
                if t is None and not b1 and not b2:
                    continue
                if (rel, i) in dev:
                    continue
                st = ("tool-role" if (t["roles"] != "").any() else "tool-norole") if t is not None else "call" if b2 and HIGH.search(code) else "call-weak" if b2 else "token"
                rows.append((c.id, c.lang, rel, i, st, t is not None, b1, b2, line.strip()[:200]))
    return pd.DataFrame(rows, columns=["client", "lang", "file", "line", "stratum", "T", "B1", "B2", "code"])


def sample(cfg: Config, n_role=45, n_norole=15, n_call=40, n_weak=15, n_token=15, seed=20270615, force=False) -> list[str]:
    rnd = random.Random(seed)
    msgs = []
    fr = frame(cfg)
    fr.drop(columns="code").to_csv(_mk() / "frame.csv", index=False)
    size = {"tool-role": n_role, "tool-norole": n_norole, "call": n_call, "call-weak": n_weak, "token": n_token}
    pick = []
    for (lang, st), g in fr.groupby(["lang", "stratum"]):
        s = g.sample(min(size[st], len(g)), random_state=seed)
        pick.append(s.assign(weight=len(g) / len(s)))
    pick = pd.concat(pick).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    pick.insert(0, "id", [f"S{i:04d}" for i in range(len(pick))])
    link = {c.id: f"https://github.com/{c.repo}/blob/{c.tag}/" for c in cfg.clients}
    pick["url"] = [f"{link[r.client]}{r.file}#L{r.line}" for r in pick.itertuples()]
    inv = _csvs("agility/*.sites.csv").groupby(["client", "file", "line"], as_index=False).agg(
        {"alg": lambda x: "|".join(sorted(set("|".join(x).split("|")))), "roles": "first", "tau": "max", "delta": "max", "gamma": "max", "omega": "max"})
    key = pick.drop(columns=["code", "url"]).merge(inv, on=["client", "file", "line"], how="left")
    msgs.append(_write("sites", pick[["id", "client", "file", "line", "code", "url"]], key, force))

    files = fr.groupby(["lang", "client", "file"]).size().reset_index(name="n")
    rows = []
    for lang, g in files.groupby("lang"):
        for r in g.sample(frac=1.0, random_state=seed).itertuples():
            n = sum(1 for _ in open(cfg.get(r.client).path / r.file, encoding="utf-8", errors="replace"))
            if 80 <= n <= 500 and sum(x["lang"] == lang for x in rows) < 3:
                rows.append({"client": r.client, "lang": lang, "file": r.file, "n_lines": n, "url": link[r.client] + r.file})
    msgs.append(_write("files", pd.DataFrame(rows), force=force))

    w = yaml.safe_load((ROOT / "config" / "wire.yaml").read_text(encoding="utf-8"))["wire"]
    wire = pd.DataFrame([{"client": c, "role": r, "source": v["source"], "proposed": "yes" if v["iota"] else "no", "why": v["why"]}
                         for c, t in w.items() for r, v in t.items() if v["why"] != "role absent"])
    msgs.append(_write("wire", wire[["client", "role", "source"]], wire, force))
    msgs.append(_write("refmodel", pd.DataFrame([{"client": c.id, "slot": s} for c in cfg.clients for s in ("tx", "cons")]), force=force))

    ev = _csvs("mining/*.events.csv")
    if len(ev):
        repo = {c.id: f"https://github.com/{c.repo}/commit/" for c in cfg.clients}
        ev["first_commit"] = ev["commits"].str.split().str[0]
        ev["url"] = ev["client"].map(repo) + ev["first_commit"]
        msgs.append(_write("events", ev[["event_id", "client", "key", "first", "last", "first_commit", "n_commits", "url", "subjects"]], force=force))
        szz = [{"event_id": e.event_id, "client": e.client, "key": e.key, "fix": h, "url": repo[e.client] + h}
               for e in ev.itertuples() for h in str(e.fix_commits).split()]
        rnd.shuffle(szz)
        if szz:
            msgs.append(_write("szz", pd.DataFrame(szz[:100]), force=force))
        miss = _csvs("mining/*.recall.csv").drop(columns="label")
        miss["url"] = miss["client"].map(repo) + miss["sha"]
        msgs.append(_write("missed", miss, force=force))
    return msgs


def _mk():
    D.mkdir(parents=True, exist_ok=True)
    return D


# ---------------------------------------------------------------- labels
IDS = {"sites": ["id"], "files": ["client", "file"], "wire": ["client", "role"], "refmodel": ["client", "slot"],
       "events": ["client", "key", "first_commit"], "missed": ["client", "sha"], "szz": ["event_id", "fix"]}


@lru_cache(maxsize=None)
def _sheets(name: str):
    out = {}
    for r in ("r1", "r2", "final"):
        p = D / f"{name}.{r}.csv"
        if p.exists():
            df = pd.read_csv(p, keep_default_na=False, dtype=str)
            df.index = df[IDS[name]].agg("|".join, axis=1)
            out[r] = df
    return out


def _col(df, col):
    s = df[col].map(_truth)
    return s[s != ""]


def gold(name: str, col: str) -> dict | None:
    """Agreed labels: the final sheet where filled, otherwise rows on which both raters agree. None if unlabelled."""
    s = _sheets(name)
    res = {}
    if "r1" in s and "r2" in s:
        a, b = _col(s["r1"], col), _col(s["r2"], col)
        res = {k: a[k] for k in a.index.intersection(b.index) if a[k] == b[k]}
    if "final" in s:
        res.update(_col(s["final"], col).to_dict())
    return res or None


def agreement(name: str, col: str) -> dict | None:
    s = _sheets(name)
    if "r1" not in s or "r2" not in s:
        return None
    a, b = _col(s["r1"], col), _col(s["r2"], col)
    k = a.index.intersection(b.index)
    return {"n": len(k), "kappa": stats.kappa(a[k], b[k]), "agree": float((a[k] == b[k]).mean())} if len(k) else None


def _prf(d: pd.DataFrame, method: str) -> tuple[float, float, float]:
    w, y, m = d["weight"].to_numpy(float), d["y"].to_numpy(bool), d[method].to_numpy(bool)
    tp = (w * (y & m)).sum()
    p = tp / (w * m).sum() if (w * m).sum() else np.nan
    r = tp / (w * y).sum() if (w * y).sum() else np.nan
    return p, r, 2 * p * r / (p + r) if p and r else np.nan


def _prf_ci(d: pd.DataFrame, method: str, n_boot=2000, seed=7) -> dict:
    rng = np.random.default_rng(seed)
    strata = [g for _, g in d.groupby(["lang", "stratum"])]
    bs = np.array([_prf(pd.concat([g.iloc[rng.integers(0, len(g), len(g))] for g in strata]), method) for _ in range(n_boot)])
    est = _prf(d, method)
    return {k: {"est": float(est[i]), "ci95": [float(x) for x in np.nanpercentile(bs[:, i], [2.5, 97.5])]}
            for i, k in enumerate(("precision", "recall", "f1"))}


def evaluate(cfg: Config) -> dict:
    _sheets.cache_clear()
    res = {"agreement": {}}
    for name, cols in LABELS.items():
        for c in cols:
            if c not in ("comment", "evidence", "site_lines") and (a := agreement(name, c)):
                res["agreement"][f"{name}.{c}"] = a
    g = gold("sites", "is_site")
    if g:
        key = pd.read_csv(D / "sites.key.csv", keep_default_na=False)
        d = key[key["id"].isin(g)].copy()
        d["y"] = d["id"].map(g) == "yes"
        # unresolved rows shrink a stratum: rescale its weights
        full = key.groupby(["lang", "stratum"])["weight"].sum()
        d["weight"] = [full[(r.lang, r.stratum)] / n for r, n in zip(d.itertuples(), d.groupby(["lang", "stratum"])["id"].transform("size"))]
        d["T"] = d["T"].astype(str) == "True"
        cbom = _cbom_lines(cfg)
        if cbom:
            d["CBOM"] = [(r.client, r.file, r.line) in cbom for r in d.itertuples()]
        for m in ("B1", "B2"):
            d[m] = d[m].astype(str) == "True"
        res["rows_labelled"], res["rows_total"] = len(d), len(key)
        res["overall"] = {m: _prf_ci(d, m) for m in ("T", "B1", "B2", "CBOM") if m in d}
        res["per_language"] = {l: _prf_ci(x, "T", 500) for l, x in d.groupby("lang")}
        if cbom:
            cov = {c for c, _, _ in cbom}
            res["cbom_clients"] = sorted(cov)
            res["on_cbom_clients"] = {m: _prf_ci(d[d["client"].isin(cov)], m, 500) for m in ("T", "CBOM")}
        pos = d[d["T"] & d["y"]].set_index("id")
        ga, gr = gold("sites", "alg") or {}, gold("sites", "role") or {}
        norm = lambda s: frozenset(x.strip() for x in re.split(r"[|,;]", str(s).lower()) if x.strip())
        ok = [norm(ga[i]) == norm(pos.at[i, "alg"]) for i in pos.index if i in ga]
        res["accuracy_alg"] = {"n": len(ok), "acc": float(np.mean(ok)) if ok else None}
        ok = [norm(gr[i]) & norm(pos.at[i, "roles"] or "none") != frozenset() for i in pos.index if i in gr]
        res["accuracy_role"] = {"n": len(ok), "acc": float(np.mean(ok)) if ok else None}
        for c in ("tau", "delta", "gamma", "omega"):
            gc = gold("sites", c) or {}
            ids = [i for i in pos.index if i in gc]
            if ids:
                pred, true = [_truth(pos.at[i, c]) for i in ids], [gc[i] for i in ids]
                res[f"attribute_{c}"] = {"n": len(ids), "acc": float(np.mean([a == b for a, b in zip(pred, true)])), "kappa": stats.kappa(pred, true)}
    for name, col in (("events", "is_migration"), ("missed", "is_migration"), ("szz", "caused_by_event")):
        if x := gold(name, col):
            res[f"{name}_yes"] = {"n": len(x), "share": float(np.mean([v == "yes" for v in x.values()]))}
    if x := gold("files", "site_lines"):
        inv = defaultdict(set)
        for r in pd.read_csv(D / "frame.csv").itertuples():
            inv[f"{r.client}|{r.file}"].add(int(r.line))
        dev = pd.read_csv(ROOT / "config" / "dev_sites.csv")
        dev = set(zip(dev["file"], dev["line"]))
        lines = [(k, int(n)) for k, v in x.items() for n in re.findall(r"\d+", v)]
        lines = [(k, n) for k, n in lines if (k.split("|", 1)[1], n) not in dev]
        res["frame_coverage"] = {"sites_read": len(lines), "in_frame": sum(n in inv[k] for k, n in lines)}
    if x := gold("wire", "iota"):
        key = pd.read_csv(D / "wire.key.csv", keep_default_na=False)
        bad = [f"{r.client}/{r.role}" for r in key.itertuples() if x.get(f"{r.client}|{r.role}", r.proposed) != r.proposed]
        res["wire"] = {"n": len(x), "differs_from_config": bad}
    (D / "evaluation.json").write_text(json.dumps(res, indent=1))
    return res


def _cbom_lines(cfg: Config) -> set:
    """Occurrences in CycloneDX CBOM files data/cbom/<client>.json (e.g. written by CBOMkit), as (client, file, line)."""
    out = set()
    for p in (DATA / "cbom").glob("*.json"):
        for comp in json.loads(p.read_text(encoding="utf-8")).get("components", []):
            for o in (comp.get("evidence") or {}).get("occurrences", []):
                if o.get("line"):
                    out.add((p.stem, str(o["location"]).replace("\\", "/").lstrip("./"), int(o["line"])))
    return out
