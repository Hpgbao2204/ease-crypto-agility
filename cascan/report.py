"""out/REPORT.md: a compact summary of every stage, organized by research question, to send back for analysis."""
from __future__ import annotations

import glob
import json
import os
import platform
import subprocess
from pathlib import Path

import pandas as pd

from .config import OUT


def _sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30).stdout.strip().splitlines()[0]
    except Exception:
        return "n/a"


def _csvs(pattern):
    fs = [f for f in glob.glob(str(OUT / pattern)) if "@" not in Path(f).name]
    frames = [pd.read_csv(f, keep_default_na=False) for f in fs if os.path.getsize(f) > 1]
    frames = [f for f in frames if len(f)]
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()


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

    # RQ1
    L += ["## RQ1: crypto inventory", ""]
    stats = [json.loads(Path(f).read_text()) for f in glob.glob(str(OUT / "inventory" / "*.stats.json")) if "@" not in f]
    if stats:
        s = pd.DataFrame(stats)[["client", "lang", "V", "E", "E_dyn", "direct_edges", "wrappers", "sites", "unattributed"]]
        s["unattr_%"] = (100 * s["unattributed"] / s["sites"].clip(lower=1)).round(1)
        L += [_md(s.sort_values("client"), ".0f"), ""]
    inv = _csvs("inventory/*[!s].csv")
    inv = inv[inv.columns.intersection(["client", "alg", "roles", "family", "module"])] if len(inv) else inv
    if len(inv):
        piv = inv.pivot_table(index="client", columns="alg", aggfunc="size", fill_value=0)
        L += ["Sites per client and algorithm:", "", piv.reset_index().to_markdown(index=False), ""]
        r = inv.assign(role=inv["roles"].replace("", "(none)").str.split(",")).explode("role")
        L += ["Sites per client and role:", "",
              r.pivot_table(index="client", columns="role", aggfunc="size", fill_value=0).reset_index().to_markdown(index=False), ""]
    ev = OUT / "validation" / "evaluation.json"
    if ev.exists():
        L += ["Validation (labelled samples):", "", "```", ev.read_text()[:3000], "```", ""]

    # RQ2
    L += ["## RQ2: agility", ""]
    sites = _csvs("agility/*.sites.csv")
    if len(sites):
        for c in ("tau", "delta", "gamma", "iota", "omega"):
            sites[c] = sites[c].astype(str).str.lower() == "true"
        a = sites.groupby("client")[["tau", "delta", "gamma", "iota", "omega"]].mean().round(2)
        a = a.join(sites.pivot_table(index="client", columns="level", aggfunc="size", fill_value=0).add_prefix("L"))
        L += ["Attribute rates and level counts:", "", a.reset_index().to_markdown(index=False), ""]
    sc = _csvs("agility/*.scores.csv")
    if len(sc):
        p = sc[sc["lambda"] == 0.5].pivot_table(index="client", columns="role", values="A").round(2)
        L += ["A(c, r) at lambda = 0.5:", "", p.reset_index().to_markdown(index=False), ""]
        rng = sc.groupby(["client", "role"])["A"].agg(["min", "max"]).round(2).reset_index()
        L += ["Range of A over lambda in {0, .25, .5, .75, 1}:", "", _md(rng), ""]
    sp = _csvs("agility/*.spread.csv")
    if len(sp):
        L += ["Spread of quantum-vulnerable algorithms (H normalized entropy, Lambda leaks):", "",
              _md(sp[sp["qv"].astype(str).str.lower() == "true"].sort_values(["client", "n_sites"], ascending=[True, False])
                  [["client", "alg", "n_sites", "n_modules", "H", "Lambda"]]), ""]

    # RQ3
    L += ["## RQ3: past migrations", ""]
    evs = _csvs("mining/*.events.csv")
    if len(evs):
        evs["likely"] = (evs["likely"].astype(str).str.lower() == "true") if "likely" in evs else (evs["kind"] != "change")
        g = evs.groupby("client").agg(events=("event_id", "size"), likely=("likely", "sum"),
                                      D_med=("D", "median"), Delta_med=("Delta", "median"), F_med=("F", "median"),
                                      P_sum=("P", "sum"), B_W_sum=("B_W", "sum"), R_sum=("R", "sum")).reset_index()
        L += [_md(g, ".0f"), ""]
        top = evs[evs["likely"]].sort_values("Delta", ascending=False).head(30)
        L += ["Largest likely events:", "", _md(top[["event_id", "key", "kind", "a_minus", "a_plus", "D", "Delta", "F", "P",
                                                    "B_W", "R"]], ".0f"), ""]
    fp = OUT / "pre_event" / "features.csv"
    if fp.exists():
        f = pd.read_csv(fp)
        L += [f"Pre-event snapshots: {len(f)} ({int((f['status'] == 'ok').sum())} ok)", "",
              _md(f[f["status"] != "ok"][["event_id", "status"]].head(20)), ""]

    # RQ4
    L += ["## RQ4: post-quantum cost", ""]
    m = OUT / "pq" / "effort_model.json"
    if m.exists():
        L += ["Effort model:", "", "```", m.read_text()[:4000], "```", ""]
    for name, title in (("delta_pq.csv", "Predicted churn Delta_PQ(c, r)"), ("resources.csv", "Resource model"),
                        ("blocks.log", "Block sampling")):
        p = OUT / "pq" / name
        if p.exists():
            body = p.read_text() if name.endswith(".log") else _md(pd.read_csv(p))
            L += [f"{title}:", "", body, ""]
    b = OUT / "bench" / "results.csv"
    if b.exists():
        L += ["Signature benchmark (microseconds):", "", _md(pd.read_csv(b), ".1f"), ""]
    out = OUT / "REPORT.md"
    out.write_text("\n".join(L), encoding="utf-8")
    return out
