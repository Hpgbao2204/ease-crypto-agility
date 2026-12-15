"""Loading of the subject configuration and of the local data layout."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("CASCAN_DATA", ROOT / "data"))
OUT = Path(os.environ.get("CASCAN_OUT", ROOT / "out"))


@dataclass(frozen=True)
class Client:
    id: str
    ecosystem: str
    lang: str
    repo: str
    tag: str
    exclude: tuple[str, ...] = field(default_factory=tuple)

    @property
    def url(self) -> str:
        return f"https://github.com/{self.repo}.git"

    @property
    def base(self) -> str:
        """Client id without the suffix of an older release (`besu@2024` -> `besu`)."""
        return self.id.split("@", 1)[0]

    @property
    def path(self) -> Path:
        return DATA / "older" / self.id if "@" in self.id else DATA / "repos" / self.id


@dataclass(frozen=True)
class Config:
    clients: tuple[Client, ...]
    exclude_dirs: frozenset[str]
    test_file_re: re.Pattern
    older: tuple[Client, ...] = ()         # older releases for the check against the compilers (id `besu@2024`)
    heldout: str = ""                      # year of the releases that were not used to correct the front ends

    def get(self, cid: str) -> Client:
        for c in (*self.clients, *self.older):
            if c.id == cid:
                return c
        raise KeyError(cid)


def load(path: Path | None = None) -> Config:
    raw = yaml.safe_load((path or ROOT / "config" / "clients.yaml").read_text(encoding="utf-8"))
    clients = tuple(Client(exclude=tuple(c.pop("exclude", ())), **c) for c in raw["clients"])
    by = {c.id: c for c in clients}
    older = tuple(replace(by[k], id=f"{k}@{y}", tag=str(t)) for y, m in raw.get("older", {}).items() for k, t in m.items())
    return Config(clients, frozenset(raw["exclude_dir_parts"]), re.compile("|".join(raw["test_file_patterns"])), older, str(raw.get("heldout", "")))
