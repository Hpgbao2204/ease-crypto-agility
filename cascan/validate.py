"""Validation material for RQ1 and RQ2: stratified samples for two raters, grep baselines, and evaluation.

sample:   (a) up to `n_sites` inventory sites stratified by client x algorithm family, with columns for the raters'
          verdict (is it a cryptographic call site, correct algorithm, correct role) and for the five agility
          attributes; (b) `n_files` random source files that mention a cryptographic token, for recall: raters list
          every cryptographic call line in each file.
baseline: two baselines per client: B1 token grep (any line mentioning an algorithm or library token) and B2 call grep
          (a call of a catalogued API name).
evaluate: precision and recall of the tool and both baselines against the file-level labels, Cohen's kappa between
          raters, and attribute agreement for the agility classifier.
"""
from __future__ import annotations

import glob
import random
import re

import pandas as pd

from . import loc
from .agility import ALG_TOKEN
from .config import OUT, Config

CALL_TOKENS = re.compile(
    r"\b(Sign|Verify|Ecrecover|SigToPub|Recover\w*|sign_ecdsa\w*|verify_ecdsa|recover\w*|Keccak256\w*|keccak256|Sum256|"
    r"sha256|Sha256|ripemd160|Blake2\w*|blake3|Aggregate\w*|FastAggregateVerify|VerifySignature|SignSchnorr|"
    r"VerifySchnorr|secp256k1_\w+|scrypt|Pbkdf2|pbkdf2|Encrypt\w*|Decrypt\w*|GenerateKey|GenPrivKey|NewKeyedTransactor)\s*\(")


def sample(cfg: Config, n_sites=400, n_files=200, seed=20270615):
    rnd = random.Random(seed)
    frames = [pd.read_csv(f, keep_default_na=False) for f in glob.glob(str(OUT / "agility" / "*.sites.csv")) if "@" not in f]
    sites = pd.concat([f for f in frames if len(f)], ignore_index=True)
    shuffled = sites.sample(frac=1.0, random_state=seed)
    ngroups = shuffled.groupby(["client", "family"]).ngroups
    per = max(1, n_sites // max(1, ngroups))
    picked = shuffled.groupby(["client", "family"]).head(per)
    if len(picked) < n_sites:
        rest = shuffled.drop(picked.index)
        picked = pd.concat([picked, rest.head(n_sites - len(picked))])
    cols = ["client", "file", "line", "fn", "alg", "roles", "api", "tau", "delta", "gamma", "iota", "omega", "level"]
    s = picked[cols].copy()
    for r in ("r1", "r2"):
        for k in ("is_site", "alg_ok", "role", "tau", "delta", "gamma", "iota", "omega"):
            s[f"{r}_{k}"] = ""
    d = OUT / "validation"
    d.mkdir(parents=True, exist_ok=True)
    s.to_csv(d / "sample_sites.csv", index=False)
    files = []
    for c in cfg.clients:
        for f in loc.source_files(c.path, c.lang, cfg.exclude_dirs, cfg.test_file_re, c.exclude):
            try:
                if ALG_TOKEN.search(f.read_text(encoding="utf-8", errors="replace")):
                    files.append((c.id, f.relative_to(c.path).as_posix()))
            except OSError:
                pass
    rnd.shuffle(files)
    pd.DataFrame(files[:n_files], columns=["client", "file"]).assign(r1_lines="", r2_lines="") \
        .to_csv(d / "sample_files.csv", index=False)
    return len(s), min(n_files, len(files))


def baseline(cfg: Config):
    rows = []
    for c in cfg.clients:
        for f in loc.source_files(c.path, c.lang, cfg.exclude_dirs, cfg.test_file_re, c.exclude):
            rel = f.relative_to(c.path).as_posix()
            try:
                for i, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    b1, b2 = bool(ALG_TOKEN.search(line)), bool(CALL_TOKENS.search(line))
                    if b1 or b2:
                        rows.append((c.id, rel, i, b1, b2))
            except OSError:
                pass
    df = pd.DataFrame(rows, columns=["client", "file", "line", "B1_token", "B2_call"])
    (OUT / "validation").mkdir(parents=True, exist_ok=True)
    df.to_csv(OUT / "validation" / "baselines.csv", index=False)
    return df.groupby("client")[["B1_token", "B2_call"]].sum()


def _lines(cell: str) -> set[int]:
    return {int(x) for x in re.findall(r"\d+", str(cell))}


def kappa(a, b) -> float:
    a, b = list(a), list(b)
    cats = sorted(set(a) | set(b))
    n = len(a)
    if n == 0:
        return float("nan")
    po = sum(x == y for x, y in zip(a, b)) / n
    pe = sum((a.count(k) / n) * (b.count(k) / n) for k in cats)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def evaluate() -> dict:
    d = OUT / "validation"
    res = {}
    files = pd.read_csv(d / "sample_files.csv", keep_default_na=False)
    lab = files[(files["r1_lines"] != "") | (files["r2_lines"] != "")]
    if len(lab):
        inv = pd.concat([pd.read_csv(f, keep_default_na=False) for f in glob.glob(str(OUT / "inventory" / "*.csv"))
                         if "@" not in f and not f.endswith(("wrappers.csv",))], ignore_index=True)
        base = pd.read_csv(d / "baselines.csv")
        tools = {"tool": inv, "B1_token": base[base["B1_token"]], "B2_call": base[base["B2_call"]]}
        for name, t in tools.items():
            tp = fp = fn = 0
            for r in lab.itertuples(index=False):
                gold = _lines(r.r1_lines) & _lines(r.r2_lines) if r.r2_lines else _lines(r.r1_lines)
                found = set(t[(t["client"] == r.client) & (t["file"] == r.file)]["line"].astype(int))
                tp += len(found & gold); fp += len(found - gold); fn += len(gold - found)
            p = tp / (tp + fp) if tp + fp else float("nan")
            rc = tp / (tp + fn) if tp + fn else float("nan")
            res[name] = {"precision": p, "recall": rc, "f1": 2 * p * rc / (p + rc) if p and rc else float("nan")}
        both = lab[(lab["r1_lines"] != "") & (lab["r2_lines"] != "")]
        res["files_labelled"], res["files_double_labelled"] = len(lab), len(both)
    sites = pd.read_csv(d / "sample_sites.csv", keep_default_na=False)
    for k in ("is_site", "alg_ok", "role", "tau", "delta", "gamma", "iota", "omega"):
        both = sites[(sites[f"r1_{k}"] != "") & (sites[f"r2_{k}"] != "")]
        if len(both):
            res[f"kappa_{k}"] = kappa(both[f"r1_{k}"], both[f"r2_{k}"])
        if k in ("is_site", "alg_ok") and (sites[f"r1_{k}"] != "").any():
            v = sites[f"r1_{k}"].str.lower().isin(("1", "y", "yes", "true"))
            res[f"precision_{k}"] = float(v[sites[f"r1_{k}"] != ""].mean())
        if k in ("tau", "delta", "gamma", "iota", "omega") and (sites[f"r1_{k}"] != "").any():
            m = sites[f"r1_{k}"] != ""
            gold = sites.loc[m, f"r1_{k}"].str.lower().isin(("1", "y", "yes", "true"))
            pred = sites.loc[m, k].astype(str).str.lower() == "true"
            res[f"accuracy_{k}"] = float((gold == pred).mean())
    return res
