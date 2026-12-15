"""Block sampling for the PQ resource model (RQ4): transaction counts, sizes, and authorizations per transaction.

Blocks are sampled uniformly over the last `days` days from public read-only endpoints (config/pq.yaml). A chain
whose endpoint fails is skipped and logged; the size model then reports it as missing instead of guessing.
"""
from __future__ import annotations

import base64
import random
import time

import pandas as pd
import requests
import yaml

from .config import OUT, ROOT

H = {"User-Agent": "cascan-research", "Content-Type": "application/json"}


def _get(url, **kw):
    for attempt in range(4):
        try:
            r = requests.get(url, headers=H, timeout=30, **kw)
            if r.status_code == 429:
                time.sleep(5 * (attempt + 1))
                continue
            r.raise_for_status()
            return r.json() if "json" in r.headers.get("content-type", "") or r.text[:1] in "[{" else r.text
        except requests.RequestException:
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"GET failed: {url}")


def _rpc(url, method, params):
    for attempt in range(4):
        try:
            r = requests.post(url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, headers=H, timeout=30)
            if r.status_code == 429:
                time.sleep(5 * (attempt + 1))
                continue
            r.raise_for_status()
            j = r.json()
            if "error" in j:
                raise RuntimeError(j["error"])
            return j["result"]
        except requests.RequestException:
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"RPC failed: {method}")


def bitcoin(ep, n, days):
    tip = int(_get(f"{ep}/blocks/tip/height"))
    rows = []
    for h in sorted(random.sample(range(tip - 144 * days, tip), n)):
        bh = _get(f"{ep}/block-height/{h}")
        b = _get(f"{ep}/block/{bh}")
        txs = _get(f"{ep}/block/{bh}/txs/0")  # first 25 transactions (coinbase first)
        ins = [len(t["vin"]) for t in txs[1:]]
        rows.append({"chain": "bitcoin", "height": h, "n_tx": b["tx_count"], "bytes": b["size"], "weight": b["weight"],
                     "auth_per_tx": sum(ins) / len(ins) if ins else None})
        time.sleep(0.3)
    return rows


def ethereum(ep, n, days):
    tip = int(_rpc(ep, "eth_blockNumber", []), 16)
    rows = []
    for h in sorted(random.sample(range(tip - 7200 * days, tip), n)):
        b = _rpc(ep, "eth_getBlockByNumber", [hex(h), False])
        rows.append({"chain": "ethereum", "height": h, "n_tx": len(b["transactions"]), "bytes": int(b["size"], 16),
                     "gas_used": int(b["gasUsed"], 16), "gas_limit": int(b["gasLimit"], 16), "auth_per_tx": 1.0})
        time.sleep(0.1)
    return rows


def cosmos(ep, n, days):
    tip = int(_get(f"{ep}/cosmos/base/tendermint/v1beta1/blocks/latest")["block"]["header"]["height"])
    per_day = 14400  # about 6 s blocks; only used to spread the sample
    rows = []
    for h in sorted(random.sample(range(tip - per_day * days, tip), n)):
        b = _get(f"{ep}/cosmos/base/tendermint/v1beta1/blocks/{h}")["block"]
        txs = b["data"].get("txs") or []
        sizes = [len(base64.b64decode(t)) for t in txs]
        sigs = [s for s in b["last_commit"]["signatures"] if s.get("signature")]
        rows.append({"chain": "cosmos", "height": h, "n_tx": len(txs), "bytes": sum(sizes),
                     "auth_per_tx": 1.0 if txs else None, "commit_sigs": len(sigs)})
        time.sleep(0.2)
    return rows


def solana(ep, n, days):
    tip = int(_rpc(ep, "getSlot", []))
    rows = []
    for s in sorted(random.sample(range(tip - 216000 * days, tip), n)):
        try:
            b = _rpc(ep, "getBlock", [s, {"transactionDetails": "signatures", "rewards": False,
                                          "maxSupportedTransactionVersion": 0}])
        except RuntimeError:
            continue  # skipped slot
        rows.append({"chain": "solana", "height": s, "n_tx": len(b.get("signatures", [])), "auth_per_tx": None})
        time.sleep(0.5)
    return rows


def aptos(ep, n, days):
    tip = int(_get(f"{ep}")["block_height"])
    rows = []
    for h in sorted(random.sample(range(max(1, tip - 300000 * days), tip), n)):
        b = _get(f"{ep}/blocks/by_height/{h}", params={"with_transactions": "true"})
        user = [t for t in b.get("transactions", []) if t.get("type") == "user_transaction"]
        multi = sum(1 for t in user if "multi" in str(t.get("signature", {}).get("type", "")))
        rows.append({"chain": "aptos", "height": h, "n_tx": len(user), "auth_per_tx": 1.0 if user else None,
                     "multi_sig_tx": multi})
        time.sleep(0.2)
    return rows


def run(days=30, n=None, chains=None):
    cfg = yaml.safe_load((ROOT / "config" / "pq.yaml").read_text())
    n = n or cfg["blocks_per_chain"]
    random.seed(20270615)
    fns = {"bitcoin": bitcoin, "ethereum": ethereum, "cosmos": cosmos, "solana": solana, "aptos": aptos}
    rows, log = [], []
    for ch, fn in fns.items():
        if chains and ch not in chains:
            continue
        t = time.time()
        try:
            r = fn(cfg["endpoints"][ch], n, days)
            rows += r
            log.append(f"{ch}: {len(r)} blocks in {time.time() - t:.0f}s")
        except Exception as e:  # keep the other chains
            log.append(f"{ch}: FAILED {e}")
        print(log[-1], flush=True)
    d = OUT / "pq"
    d.mkdir(parents=True, exist_ok=True)
    df = pd.DataFrame(rows)
    df.to_csv(d / "blocks.csv", index=False)
    (d / "blocks.log").write_text("\n".join(log))
    return df
