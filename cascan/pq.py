"""Stage 5 (RQ4): effort model calibrated on past migrations and resource model for post-quantum signatures.

Effort model: log(1 + Delta) = b0 + b1 log(1 + |S|) + b2 H + b3 A + b4 log(1 + Lambda) over migration events, with the
features measured on the snapshot before each event (pre-event inventory) for the event's algorithm family.
Reported: coefficients with bootstrap 95% CIs, R^2, leave-one-out error, and Spearman correlations between the agility
score and effort (the criterion check of the agility scale used in RQ2/RQ3). Predictions Delta_PQ(c, r) use the
features of the pinned release for the quantum-vulnerable sites of each role.

Resource model: per chain, Delta_tx(Sigma) = k (|sig_S| - |sig_0| + chi (|pk_S| - |pk_0|)) and the relative
throughput theta(Sigma) = u / (u + Delta_tx) where u is the mean per-transaction budget usage (bytes, weight, or gas).
"""
from __future__ import annotations

import glob
import math

import numpy as np
import pandas as pd
import yaml
from scipy import stats

from .config import OUT, ROOT

KEY_FAMILY = {"schnorr": "sig", "ecdsa-secp256k1": "sig", "ecdsa-p256": "sig", "ed25519": "sig", "sr25519": "sig",
              "bls12-381": "sig", "bn254": "sig", "kzg": "sig", "ecies/noise": "kem", "keccak/sha": "hash",
              "kdf/keystore": "kdf", "pq": "sig"}
FEATURES = ["log_sites", "H", "A", "log_leak"]


def _truthy(s):
    return s.astype(str).str.lower().isin(("1", "true", "yes", "y", "event"))


def events_table() -> pd.DataFrame:
    """Events with labels when raters have labelled them, otherwise the `likely` heuristic (flagged)."""
    frames = [pd.read_csv(f, keep_default_na=False) for f in glob.glob(str(OUT / "mining" / "*.events.csv"))]
    frames = [f for f in frames if len(f)]
    if not frames:
        return pd.DataFrame()
    ev = pd.concat(frames, ignore_index=True)
    if "likely" not in ev:
        ev["likely"] = ev["kind"] != "change"
    ev["likely"] = ev["likely"].fillna(ev["kind"] != "change")
    labelled = ev["label"].astype(str).str.strip() != ""
    if labelled.any():
        ev = ev[_truthy(ev["label"])].assign(selection="labelled")
    else:
        ev = ev[_truthy(ev["likely"])].assign(selection="heuristic")
    return ev


def fit_effort(ev: pd.DataFrame, feats: pd.DataFrame, n_boot=2000, seed=7) -> dict:
    df = ev.merge(feats, on="event_id", how="inner")
    df = df[df["n_sites"] > 0]
    out = {"n_events": len(df), "n_clients": df["client"].nunique() if len(df) else 0}
    if len(df) < 8:
        out["note"] = "fewer than 8 events with pre-event features; model not fitted"
        return out
    df = df.assign(y=np.log1p(df["Delta"].astype(float)), log_sites=np.log1p(df["n_sites"]),
                   log_leak=np.log1p(df["Lambda"]))
    X = np.column_stack([np.ones(len(df))] + [df[f].to_numpy(float) for f in FEATURES])
    y = df["y"].to_numpy()
    beta, *_ = np.linalg.lstsq(X, y, rcond=None)
    pred = X @ beta
    r2 = 1 - ((y - pred) ** 2).sum() / ((y - y.mean()) ** 2).sum()
    loo = []
    for i in range(len(y)):
        m = np.ones(len(y), bool)
        m[i] = False
        b, *_ = np.linalg.lstsq(X[m], y[m], rcond=None)
        loo.append(abs(X[i] @ b - y[i]))
    rng = np.random.default_rng(seed)
    boots = []
    for _ in range(n_boot):
        idx = rng.integers(0, len(y), len(y))
        b, *_ = np.linalg.lstsq(X[idx], y[idx], rcond=None)
        boots.append(b)
    boots = np.array(boots)
    names = ["intercept"] + FEATURES
    out["coef"] = {n: {"beta": float(beta[i]), "ci95": [float(np.percentile(boots[:, i], 2.5)),
                                                        float(np.percentile(boots[:, i], 97.5))]} for i, n in enumerate(names)}
    out["r2"], out["loo_mae_log"] = float(r2), float(np.mean(loo))
    for target in ("Delta", "D"):
        rho, p = stats.spearmanr(df["A"], df[target].astype(float))
        bs = []
        for _ in range(n_boot):
            idx = rng.integers(0, len(df), len(df))
            bs.append(stats.spearmanr(df["A"].iloc[idx], df[target].astype(float).iloc[idx])[0])
        out[f"spearman_A_{target}"] = {"rho": float(rho), "p": float(p),
                                       "ci95": [float(np.nanpercentile(bs, 2.5)), float(np.nanpercentile(bs, 97.5))]}
    out["beta_vector"] = [float(b) for b in beta]
    return out


def current_features() -> pd.DataFrame:
    """Features of quantum-vulnerable public-key sites per (client, role) at the pinned release."""
    rows = []
    for f in glob.glob(str(OUT / "agility" / "*.sites.csv")):
        if "@" in f:
            continue
        s = pd.read_csv(f, keep_default_na=False)
        if s.empty:
            continue
        s["qv"] = s["qv"].astype(str).str.lower() == "true"
        s["tau"] = s["tau"].astype(str).str.lower() == "true"
        s = s[s["qv"]].assign(role=s["roles"].str.split(",")).explode("role")
        s = s[s["role"] != ""]
        for (c, r), g in s.groupby(["client", "role"]):
            p = g["module"].value_counts(normalize=True)
            h = -(p * np.log(p)).sum() / math.log(max(2, p.size + 1))
            rows.append({"client": c, "role": r, "n_sites": len(g), "H": h, "A": g["level"].mean() / 4,
                         "Lambda": g.loc[g["tau"], "fn"].nunique()})
    return pd.DataFrame(rows)


def predict(model: dict, cur: pd.DataFrame) -> pd.DataFrame:
    if "beta_vector" not in model or cur.empty:
        return cur.assign(Delta_PQ=np.nan)
    b = np.array(model["beta_vector"])
    X = np.column_stack([np.ones(len(cur)), np.log1p(cur["n_sites"]), cur["H"], cur["A"], np.log1p(cur["Lambda"])])
    return cur.assign(Delta_PQ=np.expm1(X @ b).round(0))


def resources(blocks: pd.DataFrame, bench: pd.DataFrame | None) -> pd.DataFrame:
    cfg = yaml.safe_load((ROOT / "config" / "pq.yaml").read_text())
    sch = cfg["schemes"]
    rows = []
    for chain, cc in cfg["chains"].items():
        b = blocks[blocks["chain"] == chain] if len(blocks) else pd.DataFrame()
        b = b[b.get("n_tx", pd.Series(dtype=float)) > 0] if len(b) else b
        base = sch[cc["baseline"]]
        k = float(b["auth_per_tx"].dropna().mean()) if len(b) and "auth_per_tx" in b and b["auth_per_tx"].notna().any() else 1.0
        for name in cfg["pq_schemes"]:
            s = sch[name]
            dtx = k * ((s["sig"] - base["sig"]) + (cc["pk_on_chain"] * (s["pk"] - base["pk"])))
            row = {"chain": chain, "scheme": name, "k_auth": round(k, 2), "delta_tx_bytes": round(dtx, 1),
                   "n_blocks": len(b)}
            if len(b):
                if cc["limit"] == "weight" and "weight" in b:
                    u = (b["weight"] / b["n_tx"]).mean()
                    row.update(mean_usage=round(u, 1), usage_unit="WU", theta=u / (u + dtx))  # witness bytes weigh 1
                elif cc["limit"] == "gas" and "gas_used" in b:
                    u = (b["gas_used"] / b["n_tx"]).mean()
                    dg = cc["calldata_gas_per_byte"] * dtx
                    row.update(mean_usage=round(u, 1), usage_unit="gas", theta=u / (u + dg))
                elif "bytes" in b and b["bytes"].sum() > 0:
                    u = (b["bytes"] / b["n_tx"]).mean()
                    row.update(mean_usage=round(u, 1), usage_unit="B", theta=u / (u + dtx))
            if chain == "solana":
                # one signer: signature + its public key in the account list + about 200 B of message body
                row["fits_in_packet"] = bool(s["sig"] + s["pk"] + 200 <= cc["packet_bytes"])
            if bench is not None and len(bench):
                v = bench[(bench["scheme"] == name) & (bench["op"] == "verify")]
                v0 = bench[(bench["scheme"] == cc["baseline"].replace("-recoverable", "")) & (bench["op"] == "verify")]
                if len(v) and len(v0):
                    row["verify_us"] = float(v["median_us"].iloc[0])
                    row["verify_ratio"] = float(v["median_us"].iloc[0] / v0["median_us"].iloc[0])
            rows.append(row)
    cl = cfg["ethereum_cl"]
    if cl.get("attesters_per_slot"):
        for name in cfg["pq_schemes"]:
            rows.append({"chain": "ethereum-cl", "scheme": name,
                         "delta_cons_bytes": cl["attesters_per_slot"] * sch[name]["sig"] - 96 * cl["aggregates_per_slot"]})
    return pd.DataFrame(rows)


def run():
    import json
    d = OUT / "pq"
    d.mkdir(parents=True, exist_ok=True)
    ev = events_table()
    fpath = OUT / "pre_event" / "features.csv"
    feats = pd.read_csv(fpath) if fpath.exists() else pd.DataFrame(columns=["event_id", "n_sites", "H", "A", "Lambda"])
    model = fit_effort(ev, feats) if len(ev) else {"note": "no events"}
    model["selection"] = ev["selection"].iloc[0] if len(ev) else None
    (d / "effort_model.json").write_text(json.dumps(model, indent=1))
    pred = predict(model, current_features())
    pred.to_csv(d / "delta_pq.csv", index=False)
    blocks = pd.read_csv(d / "blocks.csv") if (d / "blocks.csv").exists() else pd.DataFrame()
    bpath = OUT / "bench" / "results.csv"
    bench = pd.read_csv(bpath) if bpath.exists() else None
    res = resources(blocks, bench)
    res.to_csv(d / "resources.csv", index=False)
    return model, pred, res
