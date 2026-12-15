"""out/REPORT.md: a compact summary of every stage, organized by research question, to send back for analysis."""
from __future__ import annotations

import glob
import json
import os
import platform
import subprocess
from pathlib import Path

import pandas as pd

from .config import OUT, ROOT
from .config import read_csvs as _csvs


def _sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30).stdout.strip().splitlines()[0]
    except Exception:
        return "n/a"


def _json(path, title):
    return [f"{title}:", "", "```", path.read_text()[:9000], "```", ""] if path.exists() else [f"{title}: _not run_", ""]


def _md(df, floatfmt=".2f"):
    return df.to_markdown(index=False, floatfmt=floatfmt) if len(df) else "_no data_"


def write() -> Path:
    L = ["# CAScan run report", ""]
    L += ["## Environment", "",
          f"- OS: {platform.platform()}", f"- CPU: {_sh('lscpu | grep \"Model name\" | cut -d: -f2')} ({os.cpu_count()} threads)",
          f"- RAM: {_sh('free -g | grep Mem | awk \"{print \\$2}\"')} GB", f"- Python {platform.python_version()}",
          f"- {_sh('go version')}", f"- {_sh('cargo --version')}", f"- {_sh('git --version')}", ""]

    st = []
    for f in glob.glob(str(OUT / "status" / "*.json")):
        stage, key = Path(f).stem.split("--", 1)
        d = json.loads(Path(f).read_text())
        st.append({"stage": stage, "key": key, "ok": d.get("ok"), "seconds": d.get("seconds"),
                   "peak_rss_gb": d.get("peak_rss_gb"), "error": d.get("error", "")[:120]})
    st = pd.DataFrame(st)
    L += ["## Stage status", "", _md(st.sort_values(["stage", "key"]) if len(st) else st, ".1f"), ""]
    tl = OUT / "logs" / "timing.tsv"
    if tl.exists():
        L += ["### Wall time and peak memory per step", "", _md(pd.read_csv(tl, sep="\t"), ".1f"), ""]

    subj = OUT / "subjects.csv"
    L += ["## Subjects", "", _md(pd.read_csv(subj)) if subj.exists() else "_not run_", ""]

    tests = json.loads((OUT / "tests.json").read_text()) if (OUT / "tests.json").exists() else {}

    # RQ1
    L += ["## RQ1: crypto inventory", ""]
    stats = [json.loads(Path(f).read_text()) for f in glob.glob(str(OUT / "inventory" / "*.stats.json")) if "@" not in f]
    if stats:
        s = pd.DataFrame(stats)[["client", "lang", "V", "E", "E_dyn", "direct_edges", "providers", "sites", "unattributed", "ambiguous_calls"]]
        s["unattr_%"] = (100 * s["unattributed"] / s["sites"].clip(lower=1)).round(1)
        L += [_md(s.sort_values("client"), ".0f"), ""]
    ill = []
    for f in glob.glob(str(OUT / "status" / "analyze--*.json")):
        d = json.loads(Path(f).read_text())
        if d.get("ill_typed_pkgs"):
            ill.append(f"{d.get('client')}: {d['ill_typed_pkgs']} packages did not type-check")
    if ill:
        L += ["**Warning, incomplete Go call graphs:** " + "; ".join(ill) + ". Check that gcc is installed (cgo).", ""]
    inv = _csvs("agility/*.sites.csv")
    if len(inv):
        e = inv.assign(a=inv["alg"].str.split("|")).explode("a")
        L += ["Sites per client and algorithm (a call that dispatches to several algorithms counts for each):", "",
              e.pivot_table(index="client", columns="a", aggfunc="size", fill_value=0).reset_index().to_markdown(index=False), "",
              "Sites per client and operation:", "",
              inv.pivot_table(index="client", columns="op", aggfunc="size", fill_value=0).reset_index().to_markdown(index=False), ""]
        r = inv.assign(role=inv["roles"].replace("", "(none)").str.split(",")).explode("role")
        L += ["Sites per client and role:", "",
              r.pivot_table(index="client", columns="role", aggfunc="size", fill_value=0).reset_index().to_markdown(index=False), ""]
    if "rq1" in tests:
        L += ["Tests:", "", "```", json.dumps(tests["rq1"], indent=1), "```", ""]
    kept = ROOT / "results" / "oracle"
    L += _json(kept / "summary.json", "Comparison with the calls recorded by compilers (results/oracle, see docs/VALIDATION.md)")
    if (kept / "clients.csv").exists():
        L += [_md(pd.read_csv(kept / "clients.csv"), ".0f"), ""]

    # RQ2
    L += ["## RQ2: agility", ""]
    if len(inv):
        for c in ("tau", "delta", "gamma", "iota", "omega"):
            inv[c] = inv[c].astype(str).str.lower() == "true"
        a = inv.groupby("client")[["tau", "delta", "gamma", "iota", "omega"]].mean().round(2)
        a = a.join(inv.pivot_table(index="client", columns="level", aggfunc="size", fill_value=0).add_prefix("L"))
        L += ["Attribute rates and level counts:", "", a.reset_index().to_markdown(index=False), ""]
    sc = _csvs("agility/*.scores.csv")
    if len(sc):
        mid = sc[sc["lambda"] == 0.5]
        for col, title in (("A", "A(c, r), all sites"), ("A_qv", "A(c, r), quantum-vulnerable sites"), ("n_sites", "Sites per cell")):
            p = mid.assign(v=pd.to_numeric(mid[col], errors="coerce")).pivot_table(index="client", columns="role", values="v").round(2)
            L += [f"{title} (lambda = 0.5):", "", p.reset_index().to_markdown(index=False), ""]
    if "rq2" in tests:
        L += ["Tests:", "", "```", json.dumps(tests["rq2"], indent=1), "```", ""]
    L += _json(OUT / "breaktest" / "summary.json", "Break test: sites whose function the Go type checker rejects without the algorithm")
    L += _json(OUT / "sensitivity" / "summary.json", "Sensitivity to role anchors and wire identifiers")
    sp = _csvs("agility/*.spread.csv")
    if len(sp):
        L += ["Spread of quantum-vulnerable algorithms (H normalized entropy, Lambda leaking functions):", "",
              _md(sp[sp["qv"].astype(str).str.lower() == "true"].sort_values(["client", "n_sites"], ascending=[True, False])
                  [["client", "alg", "n_sites", "n_modules", "H", "Lambda"]]), ""]

    # RQ3
    L += ["## RQ3: past migrations", ""]
    evs = _csvs("mining/*.events.csv")
    cov = _csvs("mining/*.coverage.csv")
    if len(cov):
        hit = cov["found"].astype(str) == "True"
        L += [f"Mandatory specifications with an event: {int(hit.sum())} of {len(cov)} pairs of client and specification. Missing: "
              + (", ".join(cov[~hit]["client"] + " " + cov[~hit]["spec"]) or "none"), ""]
    L += _json(OUT / "oracle" / "szz.json", "Defect tracing against commits whose authors name the cause")
    if len(evs):
        g = evs.groupby("client").agg(events=("event_id", "size"), confirmed=("confirmed", lambda x: (x.astype(str) == "True").sum()), spec=("origin", lambda x: (x == "spec").sum()), D_med=("D", "median"),
                                      Delta_med=("Delta", "median"), F_med=("F", "median"), P_sum=("P", "sum"), B_W_sum=("B_W", "sum"),
                                      R_sum=("R", "sum")).reset_index()
        L += [_md(g, ".0f"), "", "All events:", "",
              _md(evs.assign(first=evs["first"].str[:10])[["event_id", "origin", "key", "kind", "confirmed", "api_lines", "first", "D", "Delta", "Delta_all", "Delta_test", "F", "P",
                                                            "n_commits", "B_W", "R", "later_fixes", "window_complete"]], ".0f"), ""]
    fp = OUT / "pre_event" / "features.csv"
    if fp.exists():
        f = pd.read_csv(fp)
        L += [f"Pre-event snapshots: {len(f)} ({int((f['status'] == 'ok').sum())} ok)", "",
              _md(f[[c for c in ("client", "key", "family", "role", "scope", "n_sites", "H", "A", "Lambda", "hardwired", "ill_typed_pkgs", "status")
                     if c in f]]), ""]
    m = OUT / "pq" / "effort_model.json"
    if m.exists():
        L += ["Association and effort model:", "", "```", m.read_text()[:9000], "```", ""]

    # RQ4
    L += ["## RQ4: post-quantum cost", ""]
    for name, title in (("delta_pq.csv", "Predicted churn Delta_PQ(c, r)"), ("resources.csv", "Resource model"),
                        ("blocks.log", "Block sampling")):
        p = OUT / "pq" / name
        if p.exists() and p.stat().st_size > 2:
            body = p.read_text() if name.endswith(".log") else _md(pd.read_csv(p), ".3f")
            L += [f"{title}:", "", body, ""]
    b = OUT / "bench" / "results.csv"
    if b.exists():
        L += ["Signature benchmark (microseconds):", "", _md(pd.read_csv(b), ".1f"), ""]
    out = OUT / "REPORT.md"
    out.write_text("\n".join(L), encoding="utf-8")
    return out
