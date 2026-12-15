"""Stage 3 (Algorithm 2): agility attributes, levels, scores A(c, r), spread H(c, a), and leak count Lambda(c, a).

Attributes of a site s in function u (static approximations; validated against manual labels in RQ2):
  tau   type leakage    u is exported and its signature names a concrete algorithm type.
  delta dispatch        the call goes through an interface/trait, or u's signature takes an abstract signer/verifier/
                        hasher (interface, trait object, generic bound).
  gamma runtime choice  u's file selects among algorithms at run time (switch/match over a key or scheme type), or
                        the same call site dispatches to several algorithms of one family.
  iota  wire identifier u's file (or the wrapper's file) carries an algorithm identifier in serialized data.
  omega wrapper         the site calls a client-side wrapper rather than a library.
Level (Eq. 3): 4 if delta & gamma & iota & !tau; 3 if delta & gamma & !tau & !iota; 2 if delta & !gamma & !tau;
               1 if omega (and none above); 0 otherwise.
"""
from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from pathlib import Path

import pandas as pd

from . import catalog as K
from .config import OUT

ALG_TOKEN = re.compile(
    r"secp256k1|secp256r1|ecdsa|ed25519|sr25519|schnorr|bls|blst|bn254|bn256|altbn128|keccak|sha256|sha3|ripemd|"
    r"blake2|blake3|ecies|x25519|kzg|p256|scrypt|pbkdf2|ellswift", re.I)
ABSTRACT = re.compile(
    r"\bdyn\s+\w|\bimpl\s+[A-Z]\w*|<\s*[A-Z]\w*\s*:\s*\w|\bwhere\b|\b(I[A-Z]\w*)\b|"
    r"\w*(Signer|Verifier|SignatureAlgorithm|SignatureScheme|Hasher|KeyType|Algorithm|Scheme|Provider|PubKey|PrivKey|"
    r"PublicKey|SecretKey|Keypair|KeyPair)\b(?!\w)", re.X)
CONCRETE_IN_ABSTRACT = re.compile(r"(Secp256k1|Ed25519|Bls|BLS|Ecdsa|ECDSA|Schnorr)\w*(PubKey|PublicKey|SecretKey|PrivKey)")
RUNTIME_SELECT = re.compile(
    r"(switch|match|when|case)\b[^\n{]{0,120}(key_?type|KeyType|sig_?type|SigType|SignatureType|algorithm|Algorithm|"
    r"scheme|Scheme|curve|Curve|flag|Flag|kind|Kind)", re.I)
WIRE_ID = re.compile(
    r"KeyType|key_type|keyType|SigType|sig_type|SignatureScheme|signature_scheme|SchemeId|scheme_flag|SignatureFlag|"
    r"AlgorithmIdentifier|TypeURL|type_url|TypeUrl|multicodec|Multicodec|PubKeyType|pub_key_type|CryptoKind|"
    r"crypto_type|KeyKind|key_kind|SIG_TYPE|KEY_TYPE|signatureType|keyAlgorithm")


@lru_cache(maxsize=20000)
def _text(root: str, rel: str) -> str:
    try:
        return (Path(root) / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


ID_METHOD = re.compile(r"(^|[.:])(Type|KeyType|key_type|Scheme|scheme|SchemeFlag|scheme_flag|flag|Algorithm|algorithm|"
                       r"AlgorithmName|getAlgorithm|GetAlgorithm|TypeTag|type_tag|sig_type|SigType)$")


def _owner(fn: str) -> str:
    """Receiver/container of a function id: '(*p.T).M' -> 'p.T'; 'src:f::T::m' -> 'src:f::T'."""
    m = re.match(r"^\(\*?([^)]+)\)\.", fn)
    if m:
        return m.group(1)
    return fn.rsplit("::", 1)[0] if "::" in fn else ""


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


def classify(client, root: Path, inv: pd.DataFrame, fns_path: Path, wrappers: pd.DataFrame) -> pd.DataFrame:
    fns = {}
    if fns_path.exists():
        with open(fns_path, encoding="utf-8") as fh:
            for line in fh:
                f = json.loads(line)
                fns[f["fn"]] = f
    cat = K.load()
    fam = {a: v["family"] for a, v in cat.algorithms.items()}
    owners_with_id = {_owner(f) for f in fns if ID_METHOD.search(f.rsplit(".", 1)[-1].rsplit("::", 1)[-1])}
    wset = set(wrappers["fn"]) if len(wrappers) else set()
    multi = inv.groupby(["fn", "file", "line"])["alg"].agg(lambda s: set(s)).to_dict()
    lang_of = inv.attrs.get("lang", "go")
    rows = []
    for r in inv.itertuples(index=False):
        f = fns.get(r.fn, {})
        sig = f.get("sig", "")
        exported = bool(f.get("exported", False))
        body = _body(str(root), f) if f else ""
        apis = [a for a in str(r.api).split("|") if a]
        wbodies = " ".join(_body(str(root), fns[a]) for a in apis if a in fns)
        sig_crypto = bool(ALG_TOKEN.search(sig)) or any(
            ALG_TOKEN.search(p) or cat.match(lang_of, p + "::x") or cat.match(lang_of, p + ".x") for p in f.get("sig_paths", []))
        tau = exported and sig_crypto
        delta = bool(r.iface) or (bool(r.dyn) and not str(r.api).startswith("(ext:")) or \
            (bool(ABSTRACT.search(sig)) and not sig_crypto)
        same_fam = {a for a in multi.get((r.fn, r.file, r.line), set()) if fam[a] == fam[r.alg]}
        gamma = len(same_fam) >= 2 or bool(RUNTIME_SELECT.search(body)) or bool(RUNTIME_SELECT.search(wbodies))
        iota = any(_owner(a) in owners_with_id for a in apis) or bool(WIRE_ID.search(body)) or bool(WIRE_ID.search(wbodies))
        omega = bool(r.omega)
        rows.append({**r._asdict(), "tau": tau, "delta": delta, "gamma": gamma, "iota": iota,
                     "level": level(tau, delta, gamma, iota, omega)})
    return pd.DataFrame(rows)


def scores(sites: pd.DataFrame, lambdas=(0.0, 0.25, 0.5, 0.75, 1.0)) -> pd.DataFrame:
    """A(c, r) = lambda * min l / 4 + (1 - lambda) / (4 |S_cr|) * sum l, one row per (client, role, lambda)."""
    rows = []
    s = sites.assign(role=sites["roles"].fillna("").str.split(",")).explode("role")
    s = s[s["role"] != ""]
    for (c, role), g in s.groupby(["client", "role"]):
        lv = g["level"]
        for lam in lambdas:
            rows.append({"client": c, "role": role, "lambda": lam, "n_sites": len(g),
                         "A": lam * lv.min() / 4 + (1 - lam) * lv.mean() / 4,
                         "min_level": int(lv.min()), "mean_level": lv.mean(),
                         **{f"share_L{k}": (lv == k).mean() for k in range(5)}})
    return pd.DataFrame(rows)


def spread(sites: pd.DataFrame, n_modules: int) -> pd.DataFrame:
    """Normalized module entropy H(c, a) and leak count Lambda(c, a) per algorithm."""
    rows = []
    for (c, a), g in sites.groupby(["client", "alg"]):
        p = g["module"].value_counts(normalize=True)
        h = -(p * p.map(math.log)).sum()
        rows.append({"client": c, "alg": a, "family": g["family"].iloc[0], "qv": bool(g["qv"].iloc[0]),
                     "n_sites": len(g), "n_modules": p.size,
                     "H": max(0.0, h / math.log(n_modules)) if n_modules > 1 else 0.0,
                     "Lambda": int(g.loc[g["tau"], "fn"].nunique())})
    return pd.DataFrame(rows)


def run(client, root: Path, lang: str) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    inv = pd.read_csv(OUT / "inventory" / f"{client}.csv", keep_default_na=False)
    wr_path = OUT / "inventory" / f"{client}.wrappers.csv"
    wr = pd.read_csv(wr_path, keep_default_na=False) if wr_path.exists() and wr_path.stat().st_size > 1 else pd.DataFrame(columns=["fn", "file"])
    fns_path = OUT / "cg" / f"{client}.fn.jsonl"
    if inv.empty:
        return inv, pd.DataFrame(), pd.DataFrame()
    for col in ("dyn", "omega", "qv"):
        inv[col] = inv[col].astype(str).str.lower().isin(("true", "1"))
    inv.attrs["lang"] = lang
    sites = classify(client, root, inv, fns_path, wr)
    modules = set()
    if fns_path.exists():
        with open(fns_path, encoding="utf-8") as fh:
            for line in fh:
                f = json.loads(line)
                modules.add(f["file"].rsplit("/", 1)[0] if "/" in f["file"] else ".")
    sc, sp = scores(sites), spread(sites, max(2, len(modules)))
    d = OUT / "agility"
    d.mkdir(parents=True, exist_ok=True)
    sites.to_csv(d / f"{client}.sites.csv", index=False)
    sc.to_csv(d / f"{client}.scores.csv", index=False)
    sp.to_csv(d / f"{client}.spread.csv", index=False)
    return sites, sc, sp
