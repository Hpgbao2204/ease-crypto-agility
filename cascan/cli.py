"""Command line entry point: `python -m cascan <command> [client ...]`.

Commands (in pipeline order):
  fetch       clone or update bare mirrors and check out the pinned tags
  subjects    subject table (kLoC, commits, PRs)
  analyze     call graph, inventory, agility for each client                        (RQ1, RQ2)
  mine        migration events with effort, defects, and reverts                    (RQ3)
  pre-event   inventory and agility on the snapshot before each event               (RQ3, RQ4)
  blocks      block samples from public endpoints                                   (RQ4)
  pq          association, effort model, and resource model                         (RQ3, RQ4)
  tests       statistical tests on spread and agility                               (RQ1, RQ2)
  oracle      inventory against the calls recorded by the compilers, catalog completeness   (RQ1)
  breaktest   levels against what the Go type checker rejects without an algorithm  (RQ2)
  sensitivity role anchors dropped and wire identifiers flipped in turn             (RQ2)
  szz         defect tracing against commits whose authors name the cause           (RQ3)
  report      write out/REPORT.md
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

from . import config, repos
from .config import OUT


def _sel(cfg, ids):
    return [cfg.get(i) for i in ids] if ids else list(cfg.clients)


def _status(stage, key, payload):
    d = OUT / "status"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{stage}--{key}.json").write_text(json.dumps(payload, indent=1, default=str))


def _each(stage, clients, fn):
    for c in clients:
        t = time.time()
        print(f"[{stage}] {c.id} ...", flush=True)
        try:
            res = fn(c) or {}
            res = res if isinstance(res, dict) else {"result": str(res)}
            _status(stage, c.id, {"ok": True, "seconds": round(time.time() - t, 1), **res})
            print(f"[{stage}] {c.id} ok in {time.time() - t:.0f}s {json.dumps(res, default=str)[:400]}", flush=True)
        except Exception as e:
            traceback.print_exc()
            _status(stage, c.id, {"ok": False, "seconds": round(time.time() - t, 1), "error": f"{type(e).__name__}: {e}"[:500]})
            print(f"[{stage}] {c.id} FAILED: {e}", flush=True)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="cascan", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("fetch", "subjects", "analyze", "mine", "oracle", "breaktest", "szz"):
        p = sub.add_parser(name)
        p.add_argument("clients", nargs="*")
        if name == "fetch":
            p.add_argument("-j", "--jobs", type=int, default=3)
        if name == "subjects":
            p.add_argument("--no-prs", action="store_true")
        if name == "analyze":
            p.add_argument("--cgo", action="store_true", help="Go front-end with cgo (needs gcc)")
    p = sub.add_parser("pre-event")
    p.add_argument("--max-library", type=int, default=None, help="cap on library events per client (seeded random draw)")
    p.add_argument("--cgo", action="store_true")
    p = sub.add_parser("blocks")
    p.add_argument("--n", type=int, default=None)
    p.add_argument("--days", type=int, default=30)
    for name in ("pq", "tests", "sensitivity", "report"):
        sub.add_parser(name)
    a = ap.parse_args(argv)
    cfg = config.load()

    if a.cmd == "fetch":
        def one(c):
            t = time.time()
            try:
                repos.fetch(c)
                repos.checkout(c)
                return f"{c.id}: ok ({time.time() - t:.0f}s)"
            except Exception as e:
                return f"{c.id}: FAILED {e}"
        with ThreadPoolExecutor(a.jobs) as ex:
            for line in ex.map(one, _sel(cfg, a.clients)):
                print(line, flush=True)
    elif a.cmd == "subjects":
        from . import subjects
        print(subjects.table(cfg, with_prs=not a.no_prs).to_string(index=False))
    elif a.cmd == "analyze":
        from . import analyze
        _each("analyze", _sel(cfg, a.clients), lambda c: analyze.analyze(c, cfg, cgo=a.cgo))
    elif a.cmd == "mine":
        from . import mining
        def one(c):
            ev, cov = mining.run(c, cfg)
            return {"events": len(ev), "spec": int((ev["origin"] == "spec").sum()) if len(ev) else 0, "confirmed": int(ev["confirmed"].sum()) if len(ev) else 0,
                    "mandatory_specs": len(cov), "mandatory_found": int(cov["found"].sum())}
        _each("mine", _sel(cfg, a.clients), one)
    elif a.cmd == "pre-event":
        from . import pre
        t = time.time()
        df = pre.run(cfg, max_library=a.max_library, cgo=a.cgo)
        ok = int((df["status"] == "ok").sum()) if len(df) else 0
        _status("pre-event", "all", {"ok": True, "seconds": round(time.time() - t, 1), "snapshots": len(df), "succeeded": ok})
    elif a.cmd == "blocks":
        from . import blocks
        t = time.time()
        df = blocks.run(days=a.days, n=a.n)
        _status("blocks", "all", {"ok": len(df) > 0, "seconds": round(time.time() - t, 1),
                                  "per_chain": df.groupby("chain").size().to_dict() if len(df) else {}})
    elif a.cmd == "pq":
        from . import pq
        model, pred, res = pq.run()
        print(json.dumps({k: v for k, v in model.items() if k != "beta_vector"}, indent=1, default=str))
        _status("pq", "all", {"ok": True, "n_events": model.get("n_events"), "predictions": len(pred), "resource_rows": len(res)})
    elif a.cmd == "tests":
        from . import tests_rq
        print(json.dumps(tests_rq.run(), indent=1)[:4000])
    elif a.cmd in ("oracle", "breaktest", "szz"):
        from . import breaktest, oracle, szz
        print(json.dumps({"oracle": oracle, "breaktest": breaktest, "szz": szz}[a.cmd].run(cfg, a.clients), indent=1))
    elif a.cmd == "sensitivity":
        from . import sensitivity
        print(json.dumps(sensitivity.run(cfg), indent=1))
    elif a.cmd == "report":
        from . import report
        print(report.write())
    return 0


if __name__ == "__main__":
    sys.exit(main())
