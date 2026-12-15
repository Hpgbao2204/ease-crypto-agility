"""Stage 3 (Algorithm 2): agility attributes, levels, scores A(c, r), spread H(c, a), and leak count Lambda(c, a).

The attributes describe the binding context of a site s, that is, the calling function u and the client-owned provider
functions that the call resolves to:
  tau    type leakage     u is visible outside its module and its signature names a type of a concrete algorithm of the
                          site's family, or a byte array whose fixed length is that of a classical key or signature.
  delta  dispatch         the receiver's static type is algorithm neutral: an interface, trait, or generic parameter
                          whose name does not denote an algorithm, or a tagged union of schemes. An interface such as
                          IEthereumEcdsa hides the library but still fixes the algorithm, so it does not count.
                          The arms of a scheme dispatcher count as well: a function whose name and owner denote no
                          algorithm and that branches into two or more algorithms presents a neutral interface.
  gamma  runtime choice   the binding context branches over schemes (a switch or match on a key, signature, or scheme
                          type, or one with arms for two or more algorithms), or the call dispatches to two or more.
  iota   wire identifier  from the specification, per client and role (config/wire.yaml).
  omega  wrapper          the call targets a client-owned function instead of a library.
Level (Eq. 3): 4 if delta & gamma & iota & !tau; 3 if delta & gamma & !tau & !iota; 2 if delta & !gamma & !tau;
               1 if omega (and none above); 0 otherwise.
Score (Eq. 4): A(c, r) = lambda (1 - h) + (1 - lambda) mean(level) / 4, where h is the share of sites at level 0 or 1.
"""
from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from pathlib import Path

import pandas as pd
import yaml

from . import catalog as K
from .config import OUT, ROOT

ALG_TOKEN = re.compile(
    r"secp256k1|secp256r1|ecdsa|ed25519|sr25519|schnorr|\bbls|bls12|BLS|blst|bn254|bn256|altbn128|keccak|sha256|sha3|ripemd|"
    r"blake2|blake3|ecies|x25519|kzg|p256|scrypt|pbkdf2|ellswift|taproot|tapscript|poseidon|blobproof", re.I)
FIXED_LEN = re.compile(r"\[\s*(?:33|48|64|65|96)\s*\]\s*(?:byte|uint8)|\[\s*u8\s*;\s*(?:33|48|64|65|96)\s*\]|"
                       r"\bBytes(?:48|65|96)\b|\bB(?:384|520|768)\b|\bFixedBytes<(?:33|48|64|65|96)>")
BRANCH = re.compile(r"\b(?:switch|match|when)\b([^\n{]{0,160})\{?")
SCHEME_VAR = re.compile(
    r"(?:(?:key|sig|signature|pubkey|pub_key|crypto|hash|digest|curve|cipher|kdf|auth\w*)_?(?:type|kind|scheme|algo\w*|id|version|flag|suite|family))"
    r"|scheme|algorithm|\balgo\b|sigversion|(?:pub_?key|priv_?key|public_?key|private_?key|signature|\bsig\b|\bpk\b|\bkey\b)\W*(?:\.\(type\)|$)", re.I)
STATE_SCHEME = re.compile(r"HashScheme|PathScheme|StateScheme")     # go-ethereum's trie layouts, not algorithms
TOKEN_FAMILY = {"sig": r"secp256k1|secp256r1|p256|ed25519|sr25519|schnorr|bls|ecdsa|rsa|taproot|passkey|webauthn|zklogin|multisig",
                "hash": r"keccak|sha-?256|sha2|sha3|sha-?512|blake2|blake3|ripemd|poseidon"}


@lru_cache(maxsize=20000)
def _text(root: str, rel: str) -> str:
    try:
        return (Path(root) / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


@lru_cache(maxsize=1)
def wire_table() -> dict:
    return yaml.safe_load((ROOT / "config" / "wire.yaml").read_text(encoding="utf-8"))["wire"]


def wire_id(client: str, roles: str, family: str) -> bool:
    """iota of a site: some role of the site has a gated algorithm identifier on the wire."""
    t = wire_table().get(client.split("@", 1)[0], {})
    rs = [r for r in str(roles).split(",") if r and r != "hash"]
    if family == "hash":
        rs = [r for r in rs if r == "vm"]
    return any(t.get(r, {}).get("iota", False) for r in rs)


def selects_scheme(body: str) -> int:
    """2 if a branch has arms for two or more algorithms of one family, 1 if it only tests a scheme discriminant."""
    found = 0
    for m in BRANCH.finditer(body):
        if SCHEME_VAR.search(m.group(1).strip()) and not STATE_SCHEME.search(body):
            found = 1
        depth, end = 0, min(len(body), m.end() + 3000)
        i = body.find("{", m.start(), m.end() + 40)
        if i < 0:
            continue
        j = i
        while j < end:
            depth += {"{": 1, "}": -1}.get(body[j], 0)
            if depth == 0:
                break
            j += 1
        arms = " ".join(re.findall(r"(?:case\s+([^:\n]+):)|([^\n{};]+?)\s*(?:=>|->)", body[i:j]) and
                        ["".join(x) for x in re.findall(r"(?:case\s+([^:\n]+):)|([^\n{};]+?)\s*(?:=>|->)", body[i:j])])
        for rx in TOKEN_FAMILY.values():
            if len({t.lower() for t in re.findall(rx, arms, re.I)}) >= 2:
                return 2
    return found


def _body(root: str, fninfo: dict) -> str:
    txt = _text(root, fninfo.get("file", ""))
    if not txt:
        return ""
    lines = txt.splitlines()
    a, b = fninfo.get("line", 1), fninfo.get("end", fninfo.get("line", 1) + 40)
    return "\n".join(lines[max(0, a - 1): b])


def level(t, d, g, i, w) -> int:
    if d and g and i and not t:
        return 4
    if d and g and not t and not i:
        return 3
    if d and not g and not t:
        return 2
    if w:
        return 1
    return 0


def classify(client, root: Path, inv: pd.DataFrame, fns_path: Path, lang: str) -> pd.DataFrame:
    fns = {}
    if fns_path.exists():
        with open(fns_path, encoding="utf-8") as fh:
            for line in fh:
                f = json.loads(line)
                fns[f["fn"]] = f
    cat = K.load()
    fam = {a: v["family"] for a, v in cat.algorithms.items()}
    selects = lru_cache(maxsize=None)(lambda fn: selects_scheme(_body(str(root), fns[fn])) if fn in fns else 0)
    asym = {"sig", "kem"}

    def leaks(f: dict, family: str) -> bool:
        if not f.get("exported"):
            return False
        sig = f.get("sig", "")
        types = sig[sig.find("("):] if "(" in sig else sig     # parameters and results, without the function's own name
        group = asym if family in asym else {family}
        for p in f.get("sig_paths", []):
            a = cat.algorithm_of(lang, p)
            if a and fam[a] in group and not a.endswith("-abstract"):
                return True
        if lang == "go":
            for p in re.findall(r"[\w./\-]+\.[A-Z]\w*", types):
                a = cat.algorithm_of("go", p)
                if a and fam[a] in group and not a.endswith("-abstract"):
                    return True
            if family in asym and re.search(r"crypto/(ecdsa|ed25519|rsa)\.\w*Key", types):
                return True
        elif lang != "rust":      # class names carry the algorithm in Java, C#, and C++
            for w in re.findall(r"\b[A-Z]\w+", types):
                a = cat.algorithm_of(lang, w)
                if a and fam[a] in group and not a.endswith("-abstract"):
                    return True
        return family in asym and bool(FIXED_LEN.search(types))

    rows = []
    for r in inv.itertuples(index=False):
        f = fns.get(r.fn, {})
        apis = [a for a in str(r.api).split("|") if a in fns]
        iface = str(r.iface)
        neutral = bool(iface) and not ALG_TOKEN.search(iface.rsplit("/", 1)[-1])
        algs = str(r.alg).split("|")
        tau = leaks(f, r.family)
        dispatcher = selects(r.fn) == 2 and not ALG_TOKEN.search("::".join(re.split(r"::|[/.]", str(r.fn))[-2:]))
        delta = neutral or bool(r.abstract) or dispatcher
        gamma = (delta and len(algs) >= 2) or selects(r.fn) > 0 or any(selects(a) for a in apis)
        iota = wire_id(client, r.roles, r.family)
        omega = bool(r.omega)
        rows.append({**r._asdict(), "tau": tau, "delta": delta, "gamma": gamma, "iota": iota,
                     "level": level(tau, delta, gamma, iota, omega)})
    return pd.DataFrame(rows)


LAMBDAS = (0.0, 0.25, 0.5, 0.75, 1.0)


def score(levels: pd.Series, lam: float = 0.5) -> float:
    return lam * (1 - (levels <= 1).mean()) + (1 - lam) * levels.mean() / 4


def scores(sites: pd.DataFrame, lambdas=LAMBDAS) -> pd.DataFrame:
    """A(c, r), one row per (client, role, lambda); also restricted to quantum-vulnerable sites (A_qv)."""
    rows = []
    s = sites.assign(role=sites["roles"].fillna("").str.split(",")).explode("role")
    s = s[s["role"] != ""]
    for (c, role), g in s.groupby(["client", "role"]):
        lv, q = g["level"], g.loc[g["qv"], "level"]
        for lam in lambdas:
            rows.append({"client": c, "role": role, "lambda": lam, "n_sites": len(g), "n_qv": len(q),
                         "A": score(lv, lam), "A_qv": score(q, lam) if len(q) else None,
                         "hardwired": (lv <= 1).mean(), "mean_level": lv.mean(),
                         **{f"share_L{k}": (lv == k).mean() for k in range(5)}})
    return pd.DataFrame(rows)


def entropy(modules: pd.Series, n_modules: int) -> float:
    """Shannon entropy of the sites over modules, normalized by log |M_c| (Eq. 5)."""
    p = modules.value_counts(normalize=True)
    h = -sum(x * math.log(x) for x in p)
    return max(0.0, h / math.log(n_modules)) if n_modules > 1 else 0.0


def spread(sites: pd.DataFrame, n_modules: int) -> pd.DataFrame:
    """Normalized module entropy H(c, a) and leak count Lambda(c, a) per algorithm."""
    rows = []
    e = sites.assign(a=sites["alg"].str.split("|")).explode("a")
    for (c, a), g in e.groupby(["client", "a"]):
        rows.append({"client": c, "alg": a, "family": g["family"].iloc[0], "qv": bool(g["qv"].iloc[0]),
                     "n_sites": len(g), "n_files": g["file"].nunique(), "n_modules": g["module"].nunique(),
                     "H": entropy(g["module"], n_modules), "Lambda": int(g.loc[g["tau"], "fn"].nunique()),
                     "mean_level": g["level"].mean()})
    return pd.DataFrame(rows)


def n_modules(fns_path: Path) -> int:
    mods = set()
    if fns_path.exists():
        with open(fns_path, encoding="utf-8") as fh:
            for line in fh:
                f = json.loads(line)["file"]
                mods.add(f.rsplit("/", 1)[0] if "/" in f else ".")
    return max(2, len(mods))


def run(client, root: Path, lang: str) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    inv = pd.read_csv(OUT / "inventory" / f"{client}.csv", keep_default_na=False)
    fns_path = OUT / "cg" / f"{client}.fn.jsonl"
    if inv.empty:
        return inv, pd.DataFrame(), pd.DataFrame()
    for col in ("dyn", "omega", "qv", "abstract"):
        inv[col] = inv[col].astype(str).str.lower().isin(("true", "1"))
    inv["iface"] = inv["iface"].fillna("")
    sites = classify(client, root, inv, fns_path, lang)
    m = n_modules(fns_path)
    sites["n_modules_client"] = m
    sc, sp = scores(sites), spread(sites, m)
    d = OUT / "agility"
    d.mkdir(parents=True, exist_ok=True)
    sites.to_csv(d / f"{client}.sites.csv", index=False)
    sc.to_csv(d / f"{client}.scores.csv", index=False)
    sp.to_csv(d / f"{client}.spread.csv", index=False)
    return sites, sc, sp


FAMILY_GROUP = {"sig": ("sig",), "kem": ("kem", "sym"), "hash": ("hash",), "kdf": ("kdf", "sym")}


def features(sites: pd.DataFrame, family: str, role: str = "", qv_only: bool = False) -> dict:
    """Structure of the code that a migration of `family` (in `role`, if given) has to change: the regressors of the
    effort model. Falls back to all roles if the family has no site in the role yet (e.g. the first precompile)."""
    nan = float("nan")
    s = sites[sites["family"].isin(FAMILY_GROUP[family])] if len(sites) else sites
    if qv_only and len(s):
        s = s[s["qv"].astype(str).str.lower() == "true"]
    scope = "family"
    if role and len(s):
        in_role = s[s["roles"].fillna("").str.split(",").map(lambda r: role in r)]
        if len(in_role):
            s, scope = in_role, "role"
        elif qv_only:
            s = in_role
    if not len(s):
        return {"n_sites": 0, "H": nan, "A": nan, "Lambda": 0, "hardwired": nan, "scope": "none"}
    lv = s["level"].astype(int)
    return {"n_sites": len(s), "H": entropy(s["module"], int(s["n_modules_client"].iloc[0])), "A": score(lv),
            "Lambda": int(s.loc[s["tau"].astype(str).str.lower() == "true", "fn"].nunique()),
            "hardwired": float((lv <= 1).mean()), "scope": scope}
