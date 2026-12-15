"""Stage 4 (Algorithm 3): mining past algorithm migrations from repository history (RQ3).

1. Candidates: commits reachable from the pinned tag that (a) mention a specification or algorithm keyword in their
   message, or (b) add or remove a cryptographic library in a dependency manifest or an import line.
2. Each candidate gets the algorithm tokens it adds (a+) and removes (a-), its churn, files, and PR number.
3. Candidates sharing an algorithm key within a gap of `gap_days` form one migration event e = (c, a-, a+, commits).
4. Effort: D (days from first to last commit), Delta (churn), F (files), P (PRs). Aftermath: SZZ defects B_W within
   W days (blame of lines changed by later fixing commits that touch the event's files) and reverts R.
Events and candidates are written for manual confirmation by two raters (column `label`).
"""
from __future__ import annotations

import re
import subprocess
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd

from .config import DATA, OUT, Client

ALGS = {
    "schnorr": r"schnorr|bip-?340|bip-?341|taproot|tapscript|musig",
    "ecdsa-secp256k1": r"secp256k1|btcec|k256|libsecp|ecrecover",
    "ecdsa-p256": r"secp256r1|\bp-?256\b|rip-?7212|eip-?7951|p256verify|webauthn|passkey",
    "ed25519": r"ed25519|eddsa|dalek",
    "sr25519": r"sr25519|schnorrkel",
    "bls12-381": r"bls12|\bbls\b|blst|herumi|eip-?2537|eip-?2333|eip-?2335",
    "bn254": r"bn254|bn256|alt_?bn128|eip-?196|eip-?197|eip-?1108",
    "kzg": r"\bkzg\b|eip-?4844|c-kzg|ckzg|peerdas|eip-?7594",
    "ecies/noise": r"\becies\b|\bnoise\b|rlpx|bip-?324|v2 ?transport|ellswift|handshake",
    "keccak/sha": r"keccak|sha-?3|sha-?256|sha256|ripemd|blake2|blake3|poseidon",
    "kdf/keystore": r"scrypt|pbkdf2|\bhkdf\b|keystore|eip-?2335|bip-?32|bip-?39",
    "pq": r"post-?quantum|ml-?dsa|dilithium|falcon|fn-?dsa|sphincs|slh-?dsa|ml-?kem|kyber|quantum",
}
ANY = "|".join(f"(?:{v})" for v in ALGS.values())
ANY_ERE = "|".join(f"({v})" for v in ALGS.values()).replace("\\b", "")
MANIFESTS = ["go.mod", "Cargo.toml", "*.gradle", "*.gradle.kts", "gradle/libs.versions.toml", "*.csproj",
             "Directory.Packages.props", "*.props", "CMakeLists.txt", "configure.ac", "src/Makefile.am"]
FIX = re.compile(r"\b(fix|fixes|fixed|bug|crash|panic|regression|incorrect|wrong|broken|consensus failure|cve)\b", re.I)
REVERT = re.compile(r"^revert\b|\breverts? (commit )?[0-9a-f]{7,40}", re.I)
PR = re.compile(r"\(#(\d+)\)|pull request #(\d+)|\bPR #?(\d+)", re.I)
MIGRATE = re.compile(r"\b(migrat\w*|replace\w*|switch\w*|swap\w*|add(ed|s)? support|support for|implement\w*|introduc\w*|"
                     r"deprecat\w*|remov\w*|drop\w*|upgrad\w*|bump\w*|port\w*|rewrite|refactor\w*|new)\b", re.I)
RS, US = "@@REC@@", "@@F@@"


def _git(mirror: Path, *args, timeout=3600) -> str:
    r = subprocess.run(["git", "-c", "core.quotepath=off", *args], cwd=mirror, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return r.stdout


def _alg_keys(text: str) -> set[str]:
    t = text.lower()
    return {k for k, rx in ALGS.items() if re.search(rx, t)}


def _log(mirror: Path, tag: str, extra: list[str]) -> list[dict]:
    out = _git(mirror, "log", tag, "--no-merges", f"--format={RS}%H{US}%aI{US}%an{US}%s{US}%b", *extra)
    rows = []
    for rec in out.split(RS)[1:]:
        h, date, author, subj, body = (rec.split(US) + [""] * 5)[:5]
        rows.append({"sha": h.strip(), "date": date.strip(), "author": author, "subject": subj.strip(), "body": body.strip()[:2000]})
    return rows


def candidates(c: Client) -> pd.DataFrame:
    mirror = DATA / "mirrors" / f"{c.id}.git"
    by_sha = {}
    # (a) message keywords
    for r in _log(mirror, c.tag, ["-i", "--perl-regexp", f"--grep={ANY}"]):
        r["via"] = "message"
        by_sha[r["sha"]] = r
    # (b) dependency manifests that add or remove crypto libraries
    for r in _log(mirror, c.tag, ["-i", "-G", ANY_ERE, "--", *MANIFESTS]):
        by_sha.setdefault(r["sha"], r)["via"] = by_sha.get(r["sha"], r).get("via", "") + "+manifest"
    rows = []
    for sha, r in by_sha.items():
        stat = _git(mirror, "show", "--numstat", "--format=", sha)
        add = dele = files = 0
        for line in stat.splitlines():
            p = line.split("\t")
            if len(p) == 3:
                files += 1
                add += int(p[0]) if p[0].isdigit() else 0
                dele += int(p[1]) if p[1].isdigit() else 0
        diff = _git(mirror, "show", "-U0", "--format=", sha, "--", *MANIFESTS) if "manifest" in r["via"] else ""
        plus = " ".join(l for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++"))
        minus = " ".join(l for l in diff.splitlines() if l.startswith("-") and not l.startswith("---"))
        a_plus, a_minus = _alg_keys(plus), _alg_keys(minus)
        msg_keys = _alg_keys(r["subject"] + " " + r["body"])
        m = PR.search(r["subject"] + " " + r["body"])
        rows.append({**r, "client": c.id, "keys": ",".join(sorted(msg_keys | a_plus | a_minus)),
                     "a_plus": ",".join(sorted(a_plus - a_minus)), "a_minus": ",".join(sorted(a_minus - a_plus)),
                     "churn": add + dele, "files": files, "pr": next((g for g in m.groups() if g), "") if m else "",
                     "label": ""})
    df = pd.DataFrame(rows)
    return df.sort_values("date") if len(df) else df


def cluster(cands: pd.DataFrame, gap_days: int = 30) -> pd.DataFrame:
    """Group candidates by primary algorithm key and time proximity into events."""
    if cands.empty:
        return pd.DataFrame()
    ev = []
    cands = cands.assign(dt=pd.to_datetime(cands["date"], utc=True))
    expl = cands.assign(key=cands["keys"].str.split(",")).explode("key")
    expl = expl[expl["key"].fillna("") != ""]
    # a commit belongs to one event: its most specific (least frequent) algorithm key
    freq = expl["key"].value_counts()
    expl = expl.assign(_f=expl["key"].map(freq)).sort_values("_f").drop_duplicates("sha").drop(columns="_f")
    for (client, key), g in expl.groupby(["client", "key"]):
        g = g.sort_values("dt")
        cur = []
        for r in g.itertuples(index=False):
            if cur and (r.dt - cur[-1].dt) > timedelta(days=gap_days):
                ev.append(_event(client, key, cur))
                cur = []
            cur.append(r)
        if cur:
            ev.append(_event(client, key, cur))
    df = pd.DataFrame(ev)
    df = df[(df["n_commits"] >= 2) | (df["Delta"] >= 50)]  # drop isolated trivial mentions
    df.insert(0, "event_id", [f"{c}-{i:03d}" for i, c in enumerate(df["client"])])
    return df.reset_index(drop=True)


def _event(client, key, rows) -> dict:
    t0, t1 = rows[0].dt, rows[-1].dt
    plus = set().union(*[set(filter(None, r.a_plus.split(","))) for r in rows])
    minus = set().union(*[set(filter(None, r.a_minus.split(","))) for r in rows])
    kind = "replace" if plus and minus else "add" if plus else "remove" if minus else "change"
    likely = kind != "change" or any(MIGRATE.search(r.subject) for r in rows)
    return {"client": client, "key": key, "kind": kind, "likely": likely, "a_plus": ",".join(sorted(plus)), "a_minus": ",".join(sorted(minus)),
            "first": t0.isoformat(), "last": t1.isoformat(), "D": max(1, (t1 - t0).days),
            "Delta": int(sum(r.churn for r in rows)), "F": int(sum(r.files for r in rows)),
            "P": len({r.pr for r in rows if r.pr}), "n_commits": len(rows),
            "commits": " ".join(r.sha for r in rows), "subjects": " | ".join(r.subject for r in rows)[:1500], "label": ""}


def aftermath(c: Client, events: pd.DataFrame, window_days: int = 180, max_fixes: int = 60) -> pd.DataFrame:
    """SZZ-style defects B_W and reverts R for each event."""
    mirror = DATA / "mirrors" / f"{c.id}.git"
    out = []
    for e in events.itertuples(index=False):
        if not e.likely:
            continue  # SZZ only for likely migrations; others keep B_W and R empty
        shas = e.commits.split()
        short = {s[:10] for s in shas}
        files = set()
        for s in shas:
            files |= set(filter(None, _git(mirror, "show", "--name-only", "--format=", s).splitlines()))
        files = sorted(files)[:200]
        until = (datetime.fromisoformat(e.last) + timedelta(days=window_days)).isoformat()
        later = _log(mirror, c.tag, [f"--since={e.first}", f"--until={until}", "--", *files]) if files else []
        later = [r for r in later if r["sha"] not in set(shas)]
        reverts = sum(1 for r in later if REVERT.search(r["subject"] + " " + r["body"]) and
                      (any(s in r["body"] for s in short) or any(sub[:40] in r["subject"] for sub in e.subjects.split(" | "))))
        defects = set()
        for r in [r for r in later if FIX.search(r["subject"])][:max_fixes]:
            diff = _git(mirror, "show", "-U0", "--format=", r["sha"], "--", *files)
            cur, ranges = None, defaultdict(list)
            for line in diff.splitlines():
                if line.startswith("--- a/"):
                    cur = line[6:]
                elif line.startswith("@@") and cur:
                    m = re.match(r"@@ -(\d+)(?:,(\d+))?", line)
                    if m and (m.group(2) or "1") != "0":
                        a, n = int(m.group(1)), int(m.group(2) or 1)
                        ranges[cur].append((a, a + min(n, 30) - 1))
            for f, rs in ranges.items():
                for a, b in rs[:10]:
                    bl = _git(mirror, "blame", "-l", "-s", "-L", f"{a},{b}", f"{r['sha']}^", "--", f, timeout=300)
                    if any(line[:10] in short for line in bl.splitlines()):
                        defects.add(r["sha"])
                        break
        out.append({"event_id": e.event_id, "B_W": len(defects), "R": reverts, "later_commits": len(later),
                    "fix_commits": ";".join(sorted(defects))})
    return events.merge(pd.DataFrame(out), on="event_id", how="left") if out else events


def run(c: Client, gap_days=30, window_days=180) -> tuple[pd.DataFrame, pd.DataFrame]:
    d = OUT / "mining"
    d.mkdir(parents=True, exist_ok=True)
    cands = candidates(c)
    cands.to_csv(d / f"{c.id}.candidates.csv", index=False)
    ev = cluster(cands, gap_days)
    if len(ev):
        ev = aftermath(c, ev, window_days)
    ev.to_csv(d / f"{c.id}.events.csv", index=False)
    return cands, ev
