"""Block sampling for the PQ resource model (RQ4): transaction counts, sizes, and authorizations per transaction.

Blocks are sampled uniformly over the last `days` days from public read-only endpoints (config/pq.yaml). A chain
whose endpoint fails is skipped and logged; the size model then reports it as missing instead of guessing.
"""
from __future__ import annotations

import base64
import json
import random
import re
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


def _btc_signatures(tx: dict) -> int:
    """ECDSA (DER) and Schnorr signatures in the witnesses and input scripts of one transaction."""
    n = 0
    for i in tx["vin"]:
        for w in i.get("witness") or []:
            size = len(w) // 2
            n += size in (64, 65) or (68 <= size <= 73 and w.startswith("30"))
        n += len(re.findall(r"4[4-9](?=30[0-9a-f]{2}02)", i.get("scriptsig", "")))
    return n


def bitcoin(ep, n, days):
    tip = int(_get(f"{ep}/blocks/tip/height"))
    rows = []
    for h in sorted(random.sample(range(tip - 144 * days, tip), n)):
        bh = _get(f"{ep}/block-height/{h}")
        b = _get(f"{ep}/block/{bh}")
        pages = max(1, (b["tx_count"] - 1) // 25 + 1)
        txs = _get(f"{ep}/block/{bh}/txs/{25 * random.randrange(pages)}")     # a random page: order follows the fee rate
        txs = [t for t in txs if not t["vin"][0].get("is_coinbase")]
        rows.append({"chain": "bitcoin", "height": h, "n_tx": b["tx_count"], "bytes": b["size"], "weight": b["weight"],
                     "auth_per_tx": sum(map(_btc_signatures, txs)) / len(txs) if txs else None})
        time.sleep(0.3)
    return rows


def ethereum(ep, n, days):
    tip = int(_rpc(ep, "eth_blockNumber", []), 16)
    rows = []
    for h in sorted(random.sample(range(tip - 7200 * days, tip), n)):
        b = _rpc(ep, "eth_getBlockByNumber", [hex(h), True])
        txs = b["transactions"]
        auth = len(txs) + sum(len(t.get("authorizationList") or []) for t in txs)      # EIP-7702 adds signatures
        rows.append({"chain": "ethereum", "height": h, "n_tx": len(txs), "bytes": int(b["size"], 16),
                     "gas_used": int(b["gasUsed"], 16), "gas_limit": int(b["gasLimit"], 16),
                     "auth_per_tx": auth / len(txs) if txs else None})
        time.sleep(0.1)
    return rows


def _proto_count(raw: bytes, field: int) -> int:
    """Number of occurrences of a length-delimited field at the top level of a protobuf message."""
    i = n = 0

    def varint(i):
        v = s = 0
        while True:
            x = raw[i]
            v |= (x & 127) << s
            i, s = i + 1, s + 7
            if x < 128:
                return v, i
    while i < len(raw):
        tag, i = varint(i)
        if tag & 7 != 2:
            return 0            # not a TxRaw envelope
        size, i = varint(i)
        n += tag >> 3 == field
        i += size
    return n


def cosmos(ep, n, days):
    tip = int(_get(f"{ep}/cosmos/base/tendermint/v1beta1/blocks/latest")["block"]["header"]["height"])
    per_day = 14400  # about 6 s blocks; only used to spread the sample
    rows = []
    for h in sorted(random.sample(range(tip - per_day * days, tip), n)):
        try:
            b = _get(f"{ep}/cosmos/base/tendermint/v1beta1/blocks/{h}")["block"]
        except RuntimeError:
            continue            # pruned by the endpoint
        txs = [base64.b64decode(t) for t in b["data"].get("txs") or []]
        sigs = [s for s in b["last_commit"]["signatures"] if s.get("signature")]
        auth = sum(_proto_count(t, 3) for t in txs)          # TxRaw.signatures
        rows.append({"chain": "cosmos", "height": h, "n_tx": len(txs), "bytes": sum(map(len, txs)),
                     "auth_per_tx": auth / len(txs) if txs else None, "commit_sigs": len(sigs)})
        time.sleep(0.2)
    return rows


VOTE_PROGRAM = bytes.fromhex("0761481d357474bb7c4d7624ebd3bdb3d8355e73d11043fc0da3538000000000")


def _sol_signatures(t: bytes) -> int:
    """Legacy and v0 transactions start with the signature count; v1 starts with version byte 0x81 and the header."""
    return t[1] if t[0] == 0x81 else t[0]


def solana(ep, n, days):
    """User transactions only: vote transactions are consensus traffic."""
    tip = int(_rpc(ep, "getSlot", []))
    rows = []
    for s in sorted(random.sample(range(tip - 216000 * days, tip), n)):
        try:
            b = _rpc(ep, "getBlock", [s, {"transactionDetails": "full", "encoding": "base64", "rewards": False,
                                          "maxSupportedTransactionVersion": 1}])
        except RuntimeError:
            continue            # skipped slot
        raw = [base64.b64decode(t["transaction"][0]) for t in b.get("transactions", [])]
        user = [t for t in raw if VOTE_PROGRAM not in t]
        rows.append({"chain": "solana", "height": s, "n_tx": len(user), "n_vote": len(raw) - len(user), "bytes": sum(map(len, user)),
                     "auth_per_tx": sum(_sol_signatures(t) for t in user) / len(user) if user else None})
        time.sleep(1.0)
    return rows


def attesters(ep) -> int:
    """Validators assigned to attest in one slot of the current epoch (median over the 32 slots)."""
    n = {}
    for c in _get(f"{ep}/eth/v1/beacon/states/head/committees")["data"]:
        n[c["slot"]] = n.get(c["slot"], 0) + len(c["validators"])
    return sorted(n.values())[len(n) // 2]


def run(days=30, n=None, chains=None):
    cfg = yaml.safe_load((ROOT / "config" / "pq.yaml").read_text(encoding="utf-8"))
    random.seed(20270615)
    fns = {"bitcoin": bitcoin, "ethereum": ethereum, "cosmos": cosmos, "solana": solana}
    rows, log = [], []
    for ch, fn in fns.items():
        if chains and ch not in chains:
            continue
        t = time.time()
        try:
            r = fn(cfg["endpoints"][ch], n or cfg["blocks_per_chain"][ch], days)
            rows += r
            log.append(f"{ch}: {len(r)} blocks in {time.time() - t:.0f}s")
        except Exception as e:  # keep the other chains
            log.append(f"{ch}: FAILED {e}")
        print(log[-1], flush=True)
    d = OUT / "pq"
    d.mkdir(parents=True, exist_ok=True)
    try:
        v = attesters(cfg["endpoints"]["beacon"])
        (d / "attesters.json").write_text(json.dumps({"attesters_per_slot": v, "queried": time.strftime("%Y-%m-%d")}))
        log.append(f"beacon: {v} attesters per slot")
    except Exception as e:
        log.append(f"beacon: FAILED {e}")
    print(log[-1], flush=True)
    df = pd.DataFrame(rows)
    df.insert(0, "sampled", time.strftime("%Y-%m-%d"))
    df.to_csv(d / "blocks.csv", index=False)
    (d / "blocks.log").write_text("\n".join(log))
    return df
