"""Command line entry point: `python -m cascan <stage> [client ...]`."""
from __future__ import annotations

import argparse
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from . import config, repos, subjects


def _sel(cfg, ids):
    return [cfg.get(i) for i in ids] if ids else list(cfg.clients)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cascan")
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="clone or update bare mirrors and check out pinned tags")
    f.add_argument("clients", nargs="*")
    f.add_argument("-j", "--jobs", type=int, default=3)
    s = sub.add_parser("subjects", help="write out/subjects.csv")
    s.add_argument("--no-prs", action="store_true")
    a = ap.parse_args(argv)
    cfg = config.load()

    if a.cmd == "fetch":
        def one(c):
            t = time.time()
            try:
                repos.fetch(c)
                repos.checkout(c)
                return f"{c.id}: ok ({time.time() - t:.0f}s)"
            except Exception as e:  # keep the other clients going
                return f"{c.id}: FAILED {e}"
        with ThreadPoolExecutor(a.jobs) as ex:
            for line in ex.map(one, _sel(cfg, a.clients)):
                print(line, flush=True)
    elif a.cmd == "subjects":
        print(subjects.table(cfg, with_prs=not a.no_prs).to_string(index=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
