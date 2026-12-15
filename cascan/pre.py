"""Pre-event snapshots (RQ3): inventory and agility at the parent of each event's first commit.

The features of the event's algorithm family on that snapshot feed the effort model and the criterion check of the
agility scale. Snapshots are extracted with `git archive` (no worktree metadata), analysed, and deleted afterwards.
"""
from __future__ import annotations

import shutil
import traceback

import numpy as np
import pandas as pd

from . import analyze, pq, repos
from .config import DATA, OUT, Config

FAMILY_ALGS = {
    "sig": {"ecdsa-secp256k1", "schnorr-bip340", "ecdsa-p256", "ed25519", "sr25519", "bls12-381", "bn254", "kzg", "rsa"},
    "kem": {"ecies-secp256k1", "noise", "x25519", "ecdh-secp256k1", "chacha20poly1305", "aes"},
    "hash": {"keccak256", "sha256", "sha512", "ripemd160", "blake2", "blake3", "poseidon"},
    "kdf": {"scrypt", "pbkdf2", "hkdf", "csprng"},
}


def snapshot(client_id: str, rev: str, dest):
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    repos.extract(DATA / "mirrors" / f"{client_id}.git", rev, dest)


def features(sites: pd.DataFrame, family: str) -> dict:
    s = sites[sites["alg"].isin(FAMILY_ALGS[family])]
    if s.empty:
        return {"n_sites": 0, "H": 0.0, "A": np.nan, "Lambda": 0}
    p = s["module"].value_counts(normalize=True)
    h = max(0.0, float(-(p * np.log(p)).sum() / np.log(max(2, p.size + 1))))
    return {"n_sites": len(s), "H": h, "A": float(s["level"].mean() / 4),
            "Lambda": int(s.loc[s["tau"].astype(str).str.lower() == "true", "fn"].nunique())}


def run(cfg: Config, per_client: int = 6, keep_snapshots: bool = False, log=print):
    ev = pq.events_table()
    if ev.empty:
        log("pre-event: no events")
        return pd.DataFrame()
    ev = ev.sort_values("first").groupby("client").tail(per_client)
    out_path = OUT / "pre_event" / "features.csv"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    done = set(pd.read_csv(out_path)["event_id"]) if out_path.exists() else set()
    rows = []
    for e in ev.itertuples(index=False):
        if e.event_id in done:
            continue
        c = cfg.get(e.client)
        first = e.commits.split()[0]
        dest = DATA / "snapshots" / e.event_id
        cid = f"{e.client}@{e.event_id}"
        try:
            snapshot(c.id, f"{first}^", dest)
            st = analyze.analyze(c, cfg, root=dest, cid=cid)
            sites = pd.read_csv(OUT / "agility" / f"{cid}.sites.csv", keep_default_na=False)
            f = features(sites, pq.KEY_FAMILY.get(e.key, "sig")) if len(sites) else {"n_sites": 0, "H": 0, "A": np.nan, "Lambda": 0}
            rows.append({"event_id": e.event_id, "client": e.client, "key": e.key, **f, "status": "ok",
                         "cg_seconds": st.get("cg_seconds")})
            log(f"pre-event {e.event_id}: {f['n_sites']} sites, A={f['A']}")
        except Exception as ex:
            rows.append({"event_id": e.event_id, "client": e.client, "key": e.key, "status": f"failed: {ex}"[:200]})
            log(f"pre-event {e.event_id}: FAILED {ex}")
            traceback.print_exc()
        finally:
            if not keep_snapshots:
                shutil.rmtree(dest, ignore_errors=True)
        pd.DataFrame(rows).to_csv(out_path, mode="a", header=not out_path.exists(), index=False)
        rows = []
    return pd.read_csv(out_path)
