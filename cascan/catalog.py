"""Crypto API catalog K and role anchors Omega_r (config/catalog.yaml)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

import yaml

from .config import ROOT

ROLES = ("tx", "cons", "p2p", "hash", "vm", "key")


@dataclass(frozen=True)
class Catalog:
    algorithms: dict
    rules: dict           # lang -> [(compiled regex, algorithm)]
    anchors: dict         # client -> role -> [compiled regex]
    provider_path: re.Pattern

    def match(self, lang: str, callee: str) -> tuple[str, str] | None:
        """(algorithm, operation) when the callee is a cryptographic operation of a catalogued API, else None."""
        name = _strip_receiver(callee).replace("ext:", "")
        leaf = re.split(r"::|\.", name)[-1]
        for rx, a in self.rules.get(lang, ()):
            if rx.match(name):
                op = operation(leaf, self.algorithms[a]["family"], lang, _is_method(callee))
                if op == "commit" and a != "kzg":
                    op = None
                if op:
                    return a, op
        return None

    def algorithm_of(self, lang: str, path: str) -> str | None:
        """Algorithm whose catalogued API a module or type path belongs to, regardless of the operation."""
        name = _strip_receiver(path).replace("ext:", "")
        sep = "::" if lang in ("rust", "cpp") else "."
        return next((a for rx, a in self.rules.get(lang, ()) if rx.match(name) or rx.match(name + sep)), None)

    def roles_of(self, client: str, fn: str) -> set[str]:
        name = fn.replace("*", "")
        return {r for r, rxs in self.anchors.get(client, {}).items() if any(rx.search(name) for rx in rxs)}


# Operations that bind a call to an algorithm. Accessors, validity checks, encodings, and the streaming updates of a
# hash or cipher object are not operations: the object is counted once, at its one-shot call or its initialization.
OPERATIONS = ("keygen", "sign", "verify", "aggregate", "commit", "params", "agree", "encrypt", "decrypt", "hash",
              "kdf", "derive")
FAMILY_OPS = {
    "sig": {"keygen", "sign", "verify", "aggregate", "commit", "params", "derive"},
    "kem": {"keygen", "agree", "encrypt", "decrypt", "sign", "verify"},
    "sym": {"encrypt", "decrypt"},
    "hash": {"hash"},
    "kdf": {"kdf"},
    "rng": set(),     # randomness is not an algorithm choice that a migration replaces; kept in K for wrappers only
}
NOT_OP = {"is", "has", "set", "with", "to", "as", "len", "size", "parse", "read", "load", "store", "serialize",
          "deserialize", "marshal", "unmarshal", "display", "fmt", "debug", "eq", "cmp", "clone", "reset", "empty",
          "zero", "equals", "validate", "register", "on", "handle", "send", "log", "print", "format", "write", "update",
          "supports", "supported", "allow", "enable", "disable", "use", "max", "min", "num", "count", "decode", "encode"}
CTOR = re.compile(r"^(new\w*|default|<init>|init|initialize|create|get_instance|instance|build|setup_?\w*|new_from_slice)$")
VERBS = [
    ("aggregate", {"aggregate", "aggregation"}),
    ("verify", {"verify", "verification", "recover", "ecrecover", "pairing", "verifies"}),
    ("sign", {"sign", "signs", "multisign"}),
    ("agree", {"ecdh", "dh", "agree", "diffie", "handshake", "encapsulate", "decapsulate", "x25519"}),
    ("encrypt", {"encrypt", "seal", "cipher", "encipher", "cbcencrypt"}),
    ("decrypt", {"decrypt", "open", "unseal", "decipher"}),
    ("commit", {"commitment", "commit", "prove", "proof", "proofs", "cells", "blob"}),
    ("keygen", {"generate", "keygen", "gen", "random", "keypair", "rand"}),
    ("params", {"p256", "s256", "curve"}),
    ("derive", {"derive", "pubkey", "public", "pub", "address", "tweak"}),
    ("kdf", {"scrypt", "pbkdf2", "hkdf", "kdf", "key", "derive", "extract", "expand", "pkcs5", "generate"}),
    ("hash", {"hash", "digest", "digestv", "hashv", "hashd64", "keccak", "keccak256", "keccak512", "sha256", "sha512",
              "sha2", "sha3", "sum256", "sum512", "ripemd160", "blake2", "blake2b", "blake2s", "blake3", "hash160",
              "hash256", "sum", "compute", "hasher", "poseidon", "twox", "f", "uint256", "autodetect"}),
]


def operation(leaf: str, family: str, lang: str = "", method: bool = False) -> str | None:
    """Operation a callee name denotes for an algorithm family, or None when the name is not an operation."""
    n = _snake(leaf.replace("$", "_")).strip("_")
    ops = FAMILY_OPS[family]
    if CTOR.match(n):   # constructing a hash, cipher, KDF, or RNG object selects the algorithm
        return {"hash": "hash", "sym": "encrypt", "kdf": "kdf"}.get(family)
    toks = [t for t in n.split("_") if t]
    if not toks:
        return None
    if family == "hash" and n in ("finalize", "finalise", "get_hash", "get_sha256"):
        return "hash" if lang == "cpp" else None   # C++ hashers are declared, not constructed by a call
    if method and n == "sum":
        return None   # hash.Hash.Sum: the hash is counted where it is constructed
    if family == "sym" and n in ("finalize", "poly1305"):
        return None
    head = toks[1] if toks[0] in ("try", "batch", "fast", "do", "internal", "unsafe", "ecdsa", "secp256k1", "check",
                                  "compute", "get", "blst", "bls", "must", "make", "new") and len(toks) > 1 else toks[0]
    if toks[0] == "get" and lang in ("java", "csharp") and "reset" not in toks:
        return None   # property getters
    if head in NOT_OP or toks[0] in NOT_OP:
        return None
    for op, words in VERBS:
        if op in ops and words & set(toks):
            if op == "derive" and family == "sig" and (toks[0] == "get" and lang != "cpp" or "by" in toks or not (
                    {"derive", "tweak", "address"} & set(toks) or n in (
                        "get_pub_key", "create_public_key", "public_key_from_private", "sk_to_pk", "ec_pubkey_create"))):
                continue
            return op
    return None


def _snake(name: str) -> str:
    name = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name)
    return re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name).lower()


def _is_method(s: str) -> bool:
    return s.startswith("(")


def _strip_receiver(s: str) -> str:
    """'(*github.com/x/y.T).M' -> 'github.com/x/y.T.M'; generic instantiations '[...]' removed."""
    s = re.sub(r"\[.*?\]", "", s)
    m = re.match(r"^\(\*?([^)]+)\)\.(.+)$", s)
    return f"{m.group(1)}.{m.group(2)}" if m else s


@lru_cache(maxsize=1)
def load() -> Catalog:
    raw = yaml.safe_load((ROOT / "config" / "catalog.yaml").read_text(encoding="utf-8"))
    rules = {lang: [(re.compile(r["p"]), r["a"]) for r in raw.get(lang, [])]
             for lang in ("go", "rust", "java", "csharp", "cpp")}
    anchors = {c: {r: [re.compile(p) for p in ps] for r, ps in roles.items()} for c, roles in raw["anchors"].items()}
    return Catalog(raw["algorithms"], rules, anchors, re.compile(raw["provider_path"], re.I))


def _pkg_of(name: str) -> str:
    n = _strip_receiver(name)
    head, _, _ = n.rpartition(".")
    # 'github.com/a/b/pkg.Type.Method' -> strip a trailing exported type segment
    if "/" in head and head.rsplit("/", 1)[-1].count(".") >= 1:
        head = head.rsplit(".", 1)[0]
    return head


def _in_catalog_pkg(self, lang: str, fn: str) -> bool:
    pkg = _pkg_of(fn)
    return any(rx.match(pkg + ".X") for rx, _ in self.rules.get(lang, ()))


Catalog.in_catalog_pkg = _in_catalog_pkg
