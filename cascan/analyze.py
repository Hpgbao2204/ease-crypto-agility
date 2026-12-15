"""Stages 2-3 for one source tree: call graph (Go: gocg; others: tree-sitter), inventory, agility."""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

from . import agility, inventory, loc, tscg
from .config import OUT, ROOT, Client, Config

GOCG = ROOT / "frontends" / "gocg" / ("gocg.exe" if os.name == "nt" else "gocg")


def go_module_path(root: Path) -> str:
    for line in (root / "go.mod").read_text(encoding="utf-8").splitlines():
        if line.startswith("module "):
            return line.split()[1].strip() + "/"
    raise RuntimeError("no module line in go.mod")


def callgraph(c: Client, cfg: Config, root: Path, cid: str, cgo: bool = False) -> dict:
    d = OUT / "cg"
    d.mkdir(parents=True, exist_ok=True)
    edges, fns, log = d / f"{cid}.edges.jsonl", d / f"{cid}.fn.jsonl", d / f"{cid}.log"
    t = time.time()
    if c.lang == "go":
        prefix = go_module_path(root)
        args = [str(GOCG), "-dir", str(root), "-prefix", prefix, "-functions", str(fns)]
        if cgo and (shutil.which("gcc") or os.environ.get("CC")):
            args.append("-cgo")
        with open(edges, "w") as eo, open(log, "w") as lo:
            r = subprocess.run(args, stdout=eo, stderr=lo, timeout=6 * 3600)
        if r.returncode != 0:
            raise RuntimeError(f"gocg failed, see {log}")
        info = {"prefix": prefix}
        import re as _re
        m = _re.search(r"\((\d+) errors, (\d+) ill-typed", log.read_text(errors="replace"))
        if m:
            info.update(load_errors=int(m.group(1)), ill_typed_pkgs=int(m.group(2)))
    else:
        files = list(loc.source_files(root, c.lang, cfg.exclude_dirs, cfg.test_file_re, c.exclude))
        nf, nc, ne, typed = tscg.build(root, c.lang, files, edges, fns)
        info = {"prefix": "src:", "files": len(files), "functions": nf, "calls": nc, "typed_receivers": round(typed, 3)}
    info["cg_seconds"] = round(time.time() - t, 1)
    return info


def analyze(c: Client, cfg: Config, root: Path | None = None, cid: str | None = None, cgo: bool = False) -> dict:
    root = root or c.path
    cid = cid or c.id
    info = callgraph(c, cfg, root, cid, cgo)
    t = time.time()
    _, st = inventory.build(cid, c.lang, OUT / "cg" / f"{cid}.edges.jsonl", OUT / "cg" / f"{cid}.fn.jsonl",
                            info["prefix"], loc.keep_fn(cfg, c), anchor_client=c.base)
    sites, sc, sp = agility.run(cid, root, c.lang)
    st.update(info, analysis_seconds=round(time.time() - t, 1))
    if len(sites):
        st["levels"] = {int(k): int(v) for k, v in sites["level"].value_counts().sort_index().items()}
    return st
