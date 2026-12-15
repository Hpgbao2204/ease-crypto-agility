"""Statistical tests used in the evaluation: Kruskal-Wallis, Dunn with Holm correction, Cliff's delta, Kendall's W,
Cohen's kappa, and bootstrap intervals that resample whole clients (events and sites of one client are not independent)."""
from __future__ import annotations

from itertools import combinations

import numpy as np
import pandas as pd
from scipy import stats


def cliffs_delta(a, b) -> float:
    a, b = np.asarray(a, float), np.asarray(b, float)
    return float(np.sign(a[:, None] - b[None, :]).mean()) if len(a) and len(b) else float("nan")


def holm(ps) -> list[float]:
    ps = np.asarray(ps, float)
    order, out, run = np.argsort(ps), np.empty(len(ps)), 0.0
    for i, k in enumerate(order):
        run = max(run, min(1.0, (len(ps) - i) * ps[k]))
        out[k] = run
    return out.tolist()


def kruskal_dunn(df: pd.DataFrame, value: str, group: str) -> dict:
    """Omnibus test and all pairwise comparisons (Dunn's z with tie correction, Holm-adjusted p, Cliff's delta)."""
    d = df[[value, group]].dropna()
    gs = {k: g[value].to_numpy(float) for k, g in d.groupby(group) if len(g) >= 3}
    if len(gs) < 2 or d[value].nunique() < 2:
        return {"note": "not enough groups"}
    d = d[d[group].isin(gs)]
    h, p = stats.kruskal(*gs.values())
    n = len(d)
    ranks = stats.rankdata(d[value])
    mean_rank = pd.Series(ranks).groupby(d[group].to_numpy()).mean()
    t = pd.Series(ranks).value_counts().to_numpy()
    var = n * (n + 1) / 12 - (t ** 3 - t).sum() / (12 * (n - 1))
    rows = []
    for a, b in combinations(gs, 2):
        z = (mean_rank[a] - mean_rank[b]) / np.sqrt(var * (1 / len(gs[a]) + 1 / len(gs[b])))
        rows.append({"a": a, "b": b, "z": float(z), "p": float(2 * stats.norm.sf(abs(z))), "cliffs_delta": cliffs_delta(gs[a], gs[b])})
    for r, q in zip(rows, holm([r["p"] for r in rows])):
        r["p_holm"] = q
    return {"H": float(h), "p": float(p), "n": n, "epsilon2": float((h - len(gs) + 1) / (n - len(gs))), "pairs": rows}


def kendalls_w(m) -> float:
    """Agreement of the rankings in the columns of m (rows = objects), with tie correction."""
    m = np.asarray(m, float)
    n, k = m.shape
    if n < 2 or k < 2:
        return float("nan")
    r = np.apply_along_axis(stats.rankdata, 0, m)
    s = ((r.sum(axis=1) - r.sum() / n) ** 2).sum()
    ties = sum((c ** 3 - c).sum() for c in (np.unique(r[:, j], return_counts=True)[1].astype(float) for j in range(k)))
    den = k ** 2 * (n ** 3 - n) - k * ties
    return float(12 * s / den) if den else float("nan")


def kappa(a, b) -> float:
    a, b = list(a), list(b)
    if not a:
        return float("nan")
    po = np.mean([x == y for x, y in zip(a, b)])
    pe = sum((a.count(k) / len(a)) * (b.count(k) / len(b)) for k in set(a) | set(b))
    return float((po - pe) / (1 - pe)) if pe < 1 else 1.0


def partial_spearman(x, y, z) -> float:
    """Spearman correlation of x and y after removing the linear effect of the ranks of z."""
    rx, ry, rz = (stats.rankdata(v) for v in (x, y, z))
    z1 = np.column_stack([np.ones(len(rz)), rz])
    ex, ey = (v - z1 @ np.linalg.lstsq(z1, v, rcond=None)[0] for v in (rx, ry))
    d = np.linalg.norm(ex) * np.linalg.norm(ey)
    return float(ex @ ey / d) if d > 1e-9 else float("nan")


def cluster_bootstrap(df: pd.DataFrame, cluster: str, fn, n_boot: int = 2000, seed: int = 7) -> list[float]:
    """95% percentile interval of fn(df), resampling clusters with replacement."""
    rng = np.random.default_rng(seed)
    groups = [g for _, g in df.groupby(cluster)]
    vals = []
    for _ in range(n_boot):
        try:
            v = fn(pd.concat([groups[i] for i in rng.integers(0, len(groups), len(groups))], ignore_index=True))
        except (ValueError, np.linalg.LinAlgError):
            continue
        if np.isfinite(v):
            vals.append(v)
    return [float(x) for x in np.percentile(vals, [2.5, 97.5])] if len(vals) >= 100 else [float("nan")] * 2
