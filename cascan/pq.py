"""Stage 5 (RQ3 and RQ4): association of agility with migration effort, effort model, and resource model.

Association: Spearman's rho between hard-wiredness 1 - A and effort (Delta, D, F, B_W) over the confirmed events,
raw and partial with the number of sites held constant; 95% intervals resample whole clients.
Effort model: log(1 + Delta) = b0 + b1 log(1 + |S|) + b2 H + b3 (1 - A) + b4 log(1 + Lambda), fitted only if at least
MIN_EVENTS events are available. It is judged by leave-one-client-out error against the median of the training events
(skill = 1 - MAE / MAE_median); predictions for a post-quantum migration are marked usable only if skill > 0.
Resource model: bytes, gas, and time of post-quantum signatures under the scenarios of config/pq.yaml, with block
bootstrap intervals for the relative throughput theta.
"""
from __future__ import annotations

import glob
import json

import numpy as np
import pandas as pd
import yaml
from scipy import stats as st

from . import agility, stats, validate
from .config import OUT, ROOT

FEATURES = ["log_sites", "H", "B", "log_leak"]        # B = 1 - A
MIN_EVENTS = 20
PUBLIC_KEY_ROLES = ("tx", "cons", "p2p", "vm", "key")


def events_table() -> pd.DataFrame:
    """Events that the raters confirmed; before labelling, every mined event, flagged `unlabelled`."""
    frames = [pd.read_csv(f, keep_default_na=False) for f in sorted(glob.glob(str(OUT / "mining" / "*.events.csv"))) if
              open(f).read(2).strip()]
    if not frames:
        return pd.DataFrame()
    ev = pd.concat(frames, ignore_index=True)
    gold = validate.gold("events", "is_migration")
    if gold is None:
        return ev.assign(selection="unlabelled")
    ev["_k"] = ev["client"] + "|" + ev["key"] + "|" + ev["commits"].str.split().str[0]
    yes = {k for k, v in gold.items() if v == "yes"}
    return ev[ev["_k"].isin(yes)].drop(columns="_k").assign(selection="labelled")


def _ols(X, y):
    return np.linalg.lstsq(X, y, rcond=None)[0]


def _design(df):
    return np.column_stack([np.ones(len(df)), np.log1p(df["n_sites"].astype(float)), df["H"].astype(float),
                            1 - df["A"].astype(float), np.log1p(df["Lambda"].astype(float))])


def fit_effort(ev: pd.DataFrame, feats: pd.DataFrame) -> tuple[dict, pd.DataFrame]:
    ok = feats[feats["status"] == "ok"] if len(feats) else feats
    ev = ev.assign(first_commit=ev["commits"].str.split().str[0])
    cols = ["client", "first_commit", "family", "role", "n_sites", "H", "A", "Lambda", "hardwired", "scope"]
    df = ev.merge(ok[cols].fillna({"role": ""}).drop_duplicates(cols[:4]), on=cols[:4], how="inner") if len(ok) else ev.iloc[0:0]
    out = {"n_confirmed_events": len(ev), "n_with_snapshot": len(df)}
    df = df[df["n_sites"] > 0] if len(df) else df
    df = df.reset_index(drop=True)
    out.update(n_events=len(df), n_clients=int(df["client"].nunique()) if len(df) else 0,
               no_prior_sites=out["n_with_snapshot"] - len(df))
    if len(df) < 8 or df["client"].nunique() < 4:
        out["note"] = "too few events with a pre-event inventory for any association"
        return out, df
    df["B"] = 1 - df["A"].astype(float)
    df["log_sites"], df["log_leak"] = np.log1p(df["n_sites"].astype(float)), np.log1p(df["Lambda"].astype(float))
    assoc = {}
    for target in ("Delta", "Delta_all", "D", "F", "P", "B_W"):
        y = pd.to_numeric(df[target], errors="coerce")
        d = df.assign(y=y).dropna(subset=["y"])
        rho, p = st.spearmanr(d["B"], d["y"])
        assoc[target] = {
            "rho": float(rho), "p": float(p), "ci95": stats.cluster_bootstrap(d, "client", lambda g: st.spearmanr(g["B"], g["y"])[0]),
            "partial_rho_given_size": stats.partial_spearman(d["B"], d["y"], d["n_sites"]),
            "partial_ci95": stats.cluster_bootstrap(d, "client", lambda g: stats.partial_spearman(g["B"], g["y"], g["n_sites"])),
            "rho_H": float(st.spearmanr(d["H"], d["y"])[0]), "rho_Lambda": float(st.spearmanr(d["Lambda"], d["y"])[0]),
            "rho_size": float(st.spearmanr(d["n_sites"], d["y"])[0])}
    # defects follow churn: hold churn constant as well
    d = df.assign(y=pd.to_numeric(df["B_W"], errors="coerce")).dropna(subset=["y"])
    d = d[d["window_complete"].astype(str) == "True"]
    if len(d) >= 8:
        assoc["B_W"]["partial_rho_given_churn"] = stats.partial_spearman(d["B"], d["y"], d["Delta"])
        assoc["B_W"]["n_window_complete"] = len(d)
    for target, q in zip(assoc, stats.holm([a["p"] for a in assoc.values()])):
        assoc[target]["p_holm"] = q
    out["association_with_hardwiredness"] = assoc
    if len(df) < MIN_EVENTS:
        out["note"] = f"fewer than {MIN_EVENTS} events: regression not fitted, association only"
        return out, df
    X, y = _design(df), np.log1p(df["Delta"].astype(float)).to_numpy()
    beta = _ols(X, y)
    names = ["intercept"] + FEATURES
    out["coef"] = {n: {"beta": float(beta[i]), "ci95": stats.cluster_bootstrap(
        df, "client", lambda g, i=i: _ols(_design(g), np.log1p(g["Delta"].astype(float)).to_numpy())[i])} for i, n in enumerate(names)}
    res = y - X @ beta
    out["r2"] = float(1 - (res ** 2).sum() / ((y - y.mean()) ** 2).sum())
    err, base = np.empty(len(y)), np.empty(len(y))
    for c in df["client"].unique():
        te = (df["client"] == c).to_numpy()
        err[te] = y[te] - X[te] @ _ols(X[~te], y[~te])
        base[te] = y[te] - np.median(y[~te])
    out["loco"] = {"mae_log": float(np.abs(err).mean()), "mae_log_median_baseline": float(np.abs(base).mean()),
                   "skill": float(1 - np.abs(err).mean() / np.abs(base).mean()),
                   "residual_q05": float(np.quantile(err, .05)), "residual_q95": float(np.quantile(err, .95))}
    out["usable_for_prediction"] = out["loco"]["skill"] > 0
    out["beta_vector"] = beta.tolist()
    return out, df


def current_features() -> pd.DataFrame:
    """Features of the quantum-vulnerable public-key sites per (client, role) at the pinned release."""
    rows = []
    for f in sorted(glob.glob(str(OUT / "agility" / "*.sites.csv"))):
        if "@" in f or open(f).read(2).strip() == "":
            continue
        s = pd.read_csv(f, keep_default_na=False)
        for role in PUBLIC_KEY_ROLES:
            x = agility.features(s, "kem" if role == "p2p" else "sig", role, qv_only=True) if len(s) else {"n_sites": 0}
            if x["n_sites"]:
                rows.append({"client": s["client"].iloc[0], "role": role, **x})
    return pd.DataFrame(rows)


def predict(model: dict, cur: pd.DataFrame, events: pd.DataFrame) -> pd.DataFrame:
    """Delta_PQ with a 90% interval from leave-one-client-out residuals. If the model has no skill, the only
    defensible reference is the distribution of past events, which is reported instead."""
    if cur.empty:
        return cur
    if "beta_vector" in model:
        mu = _design(cur) @ np.array(model["beta_vector"])
        lo, hi = model["loco"]["residual_q05"], model["loco"]["residual_q95"]
        cur = cur.assign(Delta_PQ=np.expm1(mu).round(), lo90=np.expm1(mu + lo).round(), hi90=np.expm1(mu + hi).round(),
                         usable=model["usable_for_prediction"])
    if len(events):
        d = events["Delta"].astype(float)
        cur = cur.assign(past_median=d.median(), past_q25=d.quantile(.25), past_q75=d.quantile(.75))
    return cur


# ---------------------------------------------------------------- resource model
def _ratio(num: np.ndarray, den: np.ndarray) -> float:
    return float(num.sum() / den.sum())


def resources(blocks: pd.DataFrame, bench: pd.DataFrame | None, n_boot: int = 2000, seed: int = 7) -> pd.DataFrame:
    cfg = yaml.safe_load((ROOT / "config" / "pq.yaml").read_text(encoding="utf-8"))
    sch = cfg["schemes"]
    rng = np.random.default_rng(seed)

    def t_us(scheme):
        if bench is None or not len(bench):
            return None
        v = bench[(bench["scheme"] == scheme.replace("-recoverable", "")) & (bench["op"] == "verify")]["median_us"]
        return float(v.iloc[0]) if len(v) else None

    rows = []
    for chain, cc in cfg["chains"].items():
        b = blocks[blocks["chain"] == chain] if len(blocks) else pd.DataFrame(columns=["n_tx"])
        usage_col = {"weight": "weight", "gas": "gas_used", "bytes": "bytes"}[cc["limit"]]
        usable = len(b) > 0 and usage_col in b and b[usage_col].notna().any()
        if usable:
            b = b[(b["n_tx"] > 0) & b[usage_col].notna()]
            ntx, use = b["n_tx"].to_numpy(float), b[usage_col].to_numpy(float)
            auth = b["auth_per_tx"].astype(float).fillna(b["auth_per_tx"].astype(float).mean()).to_numpy() * ntx
            boot = [rng.integers(0, len(b), len(b)) for _ in range(n_boot)]
        base = sch[cc["baseline"]]
        for name in cfg["pq_schemes"]:
            for sc in cc["scenarios"]:
                k = _ratio(auth, ntx) if usable else 1.0
                per_auth = sch[name]["sig"] + sc["pk"] * sch[name]["pk"] - base["sig"] - cc["base_pk"] * base["pk"]
                extra_gas = 0.0
                if cc["limit"] == "gas" and t_us(name) and t_us(cc["baseline"]):
                    extra_gas = cfg["ecrecover_gas"] * (t_us(name) / t_us(cc["baseline"]) - 1)
                per_auth_use = per_auth * sc["unit"] + extra_gas
                row = {"chain": chain, "scheme": name, "scenario": sc["name"], "k_auth": k, "delta_auth_bytes": per_auth,
                       "delta_tx_bytes": k * per_auth, "extra_verify_gas": round(extra_gas), "n_blocks": len(b) if usable else 0}
                if usable:
                    th = lambda i: use[i].sum() / (use[i].sum() + auth[i].sum() * per_auth_use)
                    bs = [th(i) for i in boot]
                    u = _ratio(use, ntx)
                    row.update(mean_usage_per_tx=u, unit=cc["limit"], growth=1 + k * per_auth_use / u, theta=th(np.arange(len(b))),
                               theta_lo=float(np.percentile(bs, 2.5)), theta_hi=float(np.percentile(bs, 97.5)))
                    if t_us(name):
                        row["verify_ms_per_block"] = _ratio(auth, np.ones(len(b))) * t_us(name) / 1000
                        row["verify_share_of_slot"] = row["verify_ms_per_block"] / 1000 / cc["slot_seconds"]
                if cc.get("packet_bytes"):     # a transaction must fit one packet: signature and key alone
                    size = sch[name]["sig"] + sc["pk"] * sch[name]["pk"]
                    row["fits_in_packet"] = ",".join(v for v, lim in cc["packet_bytes"].items() if size < lim) or "none"
                rows.append(row)
    cl = cfg["ethereum_cl"]
    n = None
    p = OUT / "pq" / "attesters.json"
    if p.exists():
        n = json.loads(p.read_text())["attesters_per_slot"]
    if n:
        for name in cfg["pq_schemes"]:
            row = {"chain": "ethereum-cl", "scheme": name, "scenario": "no aggregation", "attesters_per_slot": n,
                   "delta_cons_bytes": n * sch[name]["sig"] - 96 * cl["aggregates_per_slot"]}
            if t_us(name):
                row["verify_ms_per_block"] = n * t_us(name) / 1000
                row["verify_share_of_slot"] = row["verify_ms_per_block"] / 1000 / cl["slot_seconds"]
            rows.append(row)
    return pd.DataFrame(rows)


def run():
    d = OUT / "pq"
    d.mkdir(parents=True, exist_ok=True)
    ev = events_table()
    fpath = OUT / "pre_event" / "features.csv"
    feats = pd.read_csv(fpath) if fpath.exists() else pd.DataFrame()
    model, data = fit_effort(ev, feats) if len(ev) else ({"note": "no events"}, pd.DataFrame())
    model["selection"] = ev["selection"].iloc[0] if len(ev) else None
    (d / "effort_model.json").write_text(json.dumps(model, indent=1))
    data.to_csv(d / "effort_data.csv", index=False)
    pred = predict(model, current_features(), ev)
    pred.to_csv(d / "delta_pq.csv", index=False)
    bl = d / "blocks.csv"
    blocks = pd.read_csv(bl) if bl.exists() and bl.stat().st_size > 2 else pd.DataFrame()
    bpath = OUT / "bench" / "results.csv"
    bench = pd.read_csv(bpath) if bpath.exists() and bpath.stat().st_size > 60 else None
    res = resources(blocks, bench)
    res.to_csv(d / "resources.csv", index=False)
    return model, pred, res
