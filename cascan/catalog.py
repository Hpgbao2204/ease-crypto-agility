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
    wrapper_path: re.Pattern

    def match(self, lang: str, callee: str) -> str | None:
        name = _strip_receiver(callee).replace("ext:", "")
        if _is_method(callee) and not CRYPTO_OP.match(_snake(name.rsplit(".", 1)[-1])):
            return None   # String(), Bytes(), Equals() ... on key types are not cryptographic operations
        for rx, a in self.rules.get(lang, ()):
            if rx.match(name):
                return a
        return None

    def roles_of(self, client: str, fn: str) -> set[str]:
        name = fn.replace("*", "")
        return {r for r, rxs in self.anchors.get(client, {}).items() if any(rx.search(name) for rx in rxs)}


CRYPTO_OP = re.compile(
    r"^(try_)?(sign|sign_[a-z0-9_]+|verify|verify_[a-z0-9_]+|batch_verify[a-z_]*|recover[a-z0-9_]*|ecrecover|"
    r"aggregate[a-z_]*|fast_aggregate_verify|hash|hash_[a-z0-9_]+|digest|finalize|finalize_[a-z_]+|update|write|sum|"
    r"encrypt[a-z_]*|decrypt[a-z_]*|seal|open|derive[a-z_]*|ecdh|shared_secret|public_key|pubkey|pub_key|"
    r"to_public_key|verifying_key|signing_key|generate|generate_key|random|new_random|from_secret_key|"
    r"compute_[a-z_]*hash|keccak256|sha256|compute|commit|prove|blob_to_kzg_commitment|verify_[a-z_]*proof|"
    r"get_pub_key|make_new_key|sign_compact|recover_compact|sign_schnorr|verify_schnorr|initialize)$")


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower()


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
    return Catalog(raw["algorithms"], rules, anchors, re.compile(raw["wrapper_path"], re.I))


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
