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

    def match(self, lang: str, callee: str) -> str | None:
        name = _strip_receiver(callee)
        if _is_method(callee) and not CRYPTO_OP.search(name.rsplit(".", 1)[-1]):
            return None   # String(), Bytes(), Equals() ... on key types are not cryptographic operations
        for rx, a in self.rules.get(lang, ()):
            if rx.match(name):
                return a
        return None

    def roles_of(self, client: str, fn: str) -> set[str]:
        name = fn.replace("*", "")
        return {r for r, rxs in self.anchors.get(client, {}).items() if any(rx.search(name) for rx in rxs)}


CRYPTO_OP = re.compile(
    r"^(Sign|Verify|Recover|Ecrecover|Aggregate|Fast|Hash|Sum|Write|Encrypt|Decrypt|Seal|Open|Generate|Gen|"
    r"Derive|Shared|ECDH|Pub|PubKey|Address|Compress|Decompress|Unmarshal|Marshal|Parse|New|Read|Pair|Mul|Add|"
    r"Commit|Prove|Batch|Add|Key)", re.I)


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
    return Catalog(raw["algorithms"], rules, anchors)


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
