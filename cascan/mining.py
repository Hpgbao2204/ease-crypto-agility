"""Stage 4 (Algorithm 3): past algorithm migrations in repository history and their cost (RQ3).

1. Specification events. config/events.yaml lists, per client, the changes of algorithms that public specifications
   define. The commits whose subject matches the specification form the event; a matching merge commit contributes the
   commits of its branch. Commits are clustered with a gap of `SPEC_GAP` days and the cluster with the largest source
   churn is the event, so that maintenance years later does not count as part of the migration.
2. Library events. A commit that changes the *set* of cryptographic libraries in the dependency manifests (the name is
   absent from every manifest before, or after, the commit) starts an event. Version bumps never qualify. Library
   events that share a commit with a specification event are merged into it.
3. Effort, over non-test, non-generated source files of the client's language: D (days), Delta (churn), F (files), and
   P (pull requests). Delta and F count only files whose patch names the event's algorithm, library, or specification,
   because a commit may also carry unrelated work; Delta_all counts every source file and serves the sensitivity check.
4. Aftermath within W days: SZZ defects B_W (fixing commits whose removed lines blame to a commit of the event) and
   reverts R. `window_complete` is false if the pinned release is younger than the end of the window.
5. Confirmation. An event is kept only if its patches change a dependency or at least one source line that calls an
   operation of the event's algorithm family (`api_lines`); a commit that merely mentions an algorithm is no migration.
   `coverage` reports which clients have an event for a specification that their network made mandatory.
"""
from __future__ import annotations

import re
import subprocess
from collections import defaultdict
from datetime import timedelta
from functools import lru_cache
from pathlib import Path

import pandas as pd
import yaml

from . import catalog as K
from . import loc, repos
from .config import DATA, OUT, ROOT, Client, Config

SPEC_GAP, LIB_GAP, WINDOW = 90, 30, 180
MIN_DELTA = 20               # source lines; smaller commit groups are mentions, not migrations
MANIFESTS = ["go.mod", "*/go.mod", "Cargo.toml", "*/Cargo.toml", "*.gradle", "*.gradle.kts", "gradle/libs.versions.toml",
             "*.csproj", "Directory.Packages.props", "*/Directory.Packages.props"]
FIX = re.compile(r"\b(fix|fixes|fixed|bug|crash|panic|regression|incorrect|wrong|broken|consensus failure|cve)\b", re.I)
REVERT = re.compile(r"^revert\b|\breverts? (commit )?[0-9a-f]{7,40}", re.I)
PR = re.compile(r"\(#(\d+)\)|pull request #(\d+)|^merge \S*#(\d+)|\bPR #?(\d+)", re.I)
TOKENS = {
    "sig": re.compile(r"schnorr|taproot|secp256|ecdsa|ecrecover|ed25519|sr25519|\bbls|bls12|blst|bn25[46]|bn128|kzg|p256|signature|"
                      r"pub_?key|priv(ate)?_?key|signer|multisig|passkey|webauthn|zklogin|keyless", re.I),
    "kem": re.compile(r"ecies|noise|x25519|ellswift|chacha|handshake|cipher|\becdh\b|encrypt|decrypt|v2transport", re.I),
    "hash": re.compile(r"keccak|sha_?-?(2|3|256|512)|blake|poseidon|ripemd|hasher", re.I),
    "kdf": re.compile(r"scrypt|pbkdf2|hkdf|argon2|keystore", re.I),
}
MASS_COMMIT = 300
COSMETIC = re.compile(r"^\s*(//|/\*|\*|#(?!\[)|[{}()\[\];,]*\s*$)")
IMPORT = re.compile(r"^Squashed '|\bsubtree\b", re.I)      # vendored or imported code, not written for the client
RS, US = "@@REC@@", "@@F@@"


def _git(mirror: Path, *args, timeout=3600) -> str:
    r = subprocess.run(["git", "-c", "core.quotepath=off", "-c", "diff.renameLimit=2000", *args], cwd=mirror,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return r.stdout


def _log(mirror: Path, rev: str, extra: list[str]) -> list[dict]:
    out = _git(mirror, "log", rev, f"--format={RS}%H{US}%P{US}%cI{US}%s{US}%b", *extra)
    rows = []
    for rec in out.split(RS)[1:]:
        h, parents, date, subj, body = (rec.split(US) + [""] * 5)[:5]
        if IMPORT.search(subj):
            continue
        rows.append({"sha": h.strip(), "parents": parents.split(), "date": date.strip(), "subject": subj.strip(),
                     "body": body.strip()[:2000]})
    return rows


def _pr(c: dict) -> str:
    m = PR.search(c["subject"])
    return next((g for g in m.groups() if g), "") if m else ""


# ---------------------------------------------------------------- dependency manifests
def dep_names(line: str) -> list[str]:
    """Dependency names on one manifest line (Cargo, go.mod, Gradle, NuGet); internal path dependencies are ignored."""
    s = line.strip()
    if not s or s.startswith(("#", "//", "<!--")) or re.search(r"\bpath\s*=", s) or "// indirect" in s or s.startswith("replace "):
        return []
    m = re.match(r"(?:require\s+)?((?:[\w\-]+\.)+[\w\-]+/[\w./\-]+)\s+v\d", s)          # go.mod
    if m:
        return [p for p in m.group(1).split("/")[1:] if not re.fullmatch(r"v\d+", p)]
    m = re.search(r"PackageReference[^>]*Include=\"([^\"]+)\"|PackageVersion[^>]*Include=\"([^\"]+)\"", s)
    if m:
        return [m.group(1) or m.group(2)]
    m = re.findall(r"['\"]([\w.\-]+):([\w.\-]+)(?::[^'\"]*)?['\"]", s)                     # Gradle coordinates
    if m:
        return [a for _, a in m]
    m = re.match(r"([\w\-]+)\s*(?:\.\s*workspace)?\s*=\s*(.+)", s)                         # Cargo
    if m and re.match(r"[\"{t]", m.group(2)):
        p = re.search(r"package\s*=\s*\"([\w\-]+)\"", m.group(2))
        return [p.group(1) if p else m.group(1)]
    m = re.match(r"\[(?:workspace\.)?(?:dev-|build-)?dependencies\.([\w\-]+)\]", s)
    return [m.group(1)] if m else []


def library_changes(c: Client, libs: dict[str, re.Pattern], noise: re.Pattern) -> list[dict]:
    mirror = DATA / "mirrors" / f"{c.id}.git"
    if c.lang == "cpp":
        return []            # Bitcoin Core vendors its cryptography; its changes are specification events
    anylib = "|".join(x.pattern for x in libs.values()).replace("\\b", "").replace("\\w", "[A-Za-z0-9_]").replace("?:", "")
    rows = []

    @lru_cache(maxsize=None)
    def present(name: str, rev: str) -> bool:
        hits = _git(mirror, "grep", "-h", "-I", "-F", name, rev, "--", *MANIFESTS)
        return any(name in dep_names(l) for l in hits.splitlines())

    for r in _log(mirror, c.tag, ["--no-merges", "-i", "-E", "-G", anylib, "--", *MANIFESTS]):
        if not r["parents"]:
            continue
        plus, minus = set(), set()
        for line in _git(mirror, "show", "-U0", "--format=", r["sha"], "--", *MANIFESTS).splitlines():
            if line[:1] in "+-" and not line.startswith(("+++", "---")):
                (plus if line[0] == "+" else minus).update(dep_names(line[1:]))
        for fam, rx in libs.items():
            a = {n for n in plus - minus if rx.fullmatch(n) and not present(n, r["sha"] + "^") and present(n, r["sha"])}
            d = {n for n in minus - plus if rx.fullmatch(n) and not present(n, r["sha"]) and present(n, r["sha"] + "^")}
            if a or d:
                rows.append({**r, "family": fam, "a_plus": a, "a_minus": d})
    return rows


# ---------------------------------------------------------------- events
class Miner:
    def __init__(self, c: Client, cfg: Config):
        self.c, self.mirror = c, DATA / "mirrors" / f"{c.id}.git"
        self.keep = loc.keep_fn(cfg, c)
        raw = yaml.safe_load((ROOT / "config" / "events.yaml").read_text(encoding="utf-8"))
        self.specs = [s for s in raw["specs"] if c.id in s["clients"]]
        self.libs = {k: re.compile(v, re.I) for k, v in raw["libraries"].items()}
        self.noise = re.compile(raw["noise"], re.I)
        commits = _log(self.mirror, c.tag, [])
        for x in commits:
            x["dt"] = pd.Timestamp(x["date"]).tz_convert("UTC")
        self.by_sha = {x["sha"]: x for x in commits}
        self.plain = [x for x in commits if len(x["parents"]) == 1]
        self.merges = [x for x in commits if len(x["parents"]) == 2]
        self.head = max(x["dt"] for x in commits)

    @lru_cache(maxsize=None)
    def numstat(self, sha: str) -> dict:
        s = {"src": 0, "test": 0, "churn": {}}
        for line in _git(self.mirror, "show", "--numstat", "-M", "--format=", sha).splitlines():
            p = line.split("\t")
            if len(p) != 3 or not p[0].isdigit():
                continue
            path = re.sub(r"\{[^{}]*? => ([^{}]*)\}", r"\1", p[2]).replace("//", "/")
            path = path.split(" => ")[-1]
            if Path(path).suffix not in loc.EXT[self.c.lang]:
                continue
            n = int(p[0]) + int(p[1])
            if self.keep(path):
                s["src"] += n
                s["churn"][path] = s["churn"].get(path, 0) + n
            else:
                s["test"] += n
        return s

    @lru_cache(maxsize=None)
    def patch(self, sha: str) -> dict[str, str]:
        """Changed lines per source file (path -> text)."""
        out, cur = defaultdict(list), None
        for line in _git(self.mirror, "show", "-U0", "-M", "--format=", sha).splitlines():
            if line.startswith("diff --git "):
                cur = line.rsplit(" b/", 1)[-1]
                out[cur].append(cur)
            elif cur and line[:1] in "+-" and not line.startswith(("+++", "---")):
                out[cur].append(line)
        return {f: "\n".join(v) for f, v in out.items()}

    def branch(self, m: dict) -> list[str]:
        """Commits that a merge commit brought in (at most 200, otherwise it is an integration merge)."""
        shas = _git(self.mirror, "rev-list", "--no-merges", f"{m['parents'][0]}..{m['parents'][1]}").split()
        return [s for s in shas if s in self.by_sha] if len(shas) <= 200 else []

    def spec_events(self) -> list[dict]:
        out = []
        for spec in self.specs:
            rx = re.compile(spec["match"], re.I)
            shas, prs = set(), {}
            for x in self.plain:
                if rx.search(x["subject"]) and not self.noise.search(x["subject"]):
                    shas.add(x["sha"])
                    prs[x["sha"]] = _pr(x)
            for m in self.merges:
                title = m["subject"] if "#" in m["subject"] and ":" in m["subject"] else m["subject"] + " " + m["body"].split("\n")[0]
                if rx.search(title) and not self.noise.search(title.split(": ", 1)[-1]):
                    for s in self.branch(m):
                        shas.add(s)
                        prs[s] = _pr(m) or prs.get(s, "")
            # a branch is integrated at once: date its commits by the commit graph order, not by authorship
            clusters = self.clusters(shas, SPEC_GAP)
            if clusters:
                e = max((self.event(g, prs, rx, origin="spec", key=spec["id"], family=spec["family"], role=spec["role"],
                                    kind=spec["kind"]) for g in clusters), key=lambda x: x["Delta"])
                if e["Delta"] >= MIN_DELTA:
                    out.append({**e, "other_clusters": len(clusters) - 1})
        return out

    def clusters(self, shas, gap: int) -> list[list[str]]:
        xs = sorted((self.by_sha[s]["dt"], s) for s in shas)
        out = []
        for dt, s in xs:
            if out and dt - self.by_sha[out[-1][-1]]["dt"] <= timedelta(days=gap):
                out[-1].append(s)
            else:
                out.append([s])
        return out

    def event(self, shas, prs, topic: re.Pattern, **kw) -> dict:
        st = [self.numstat(s) for s in shas]
        tokens = TOKENS[kw["family"]]
        delta, files = 0, set()
        for sha, x in zip(shas, st):
            text = self.patch(sha)
            for f, n in x["churn"].items():
                if topic.search(text.get(f, "")) or tokens.search(text.get(f, "")):
                    delta += n
                    files.add(f)
        t0, t1 = self.by_sha[shas[0]]["dt"], self.by_sha[shas[-1]]["dt"]
        return {"client": self.c.id, **kw, "first": t0.isoformat(), "last": t1.isoformat(), "D": max(1, (t1 - t0).days),
                "Delta": delta, "Delta_all": sum(s["src"] for s in st), "Delta_test": sum(s["test"] for s in st), "F": len(files),
                "P": len({prs.get(s) for s in shas if prs.get(s)}) or 1, "n_commits": len(shas), "a_plus": "", "a_minus": "",
                "commits": " ".join(shas), "subjects": " | ".join(self.by_sha[s]["subject"] for s in shas)[:1500]}

    def library_events(self, taken: dict[str, dict]) -> list[dict]:
        by_fam = defaultdict(dict)
        for r in library_changes(self.c, self.libs, self.noise):
            # a commit that rewrites hundreds of files (formatting, repository merges) is not a library migration
            if r["sha"] in self.by_sha and len(self.numstat(r["sha"])["churn"]) <= MASS_COMMIT:
                by_fam[r["family"]][r["sha"]] = r
        out = []
        for fam, rs in by_fam.items():
            for g in self.clusters(rs, LIB_GAP):
                plus = set().union(*(rs[s]["a_plus"] for s in g))
                minus = set().union(*(rs[s]["a_minus"] for s in g))
                names = sorted((plus | minus) - (plus & minus))
                if not names:
                    continue
                lib = re.compile(r"(?<![\w-])(" + "|".join(re.escape(n) for n in names) + r")(?![\w-])", re.I)
                lo, hi = self.by_sha[g[0]]["dt"] - timedelta(days=LIB_GAP), self.by_sha[g[-1]]["dt"] + timedelta(days=LIB_GAP)
                shas = set(g) | {x["sha"] for x in self.plain if lo <= x["dt"] <= hi and lib.search(x["subject"])
                                 and not self.noise.search(x["subject"])}
                lib_code = re.compile("|".join(re.escape(n).replace("\\-", "[-_]") for n in names), re.I)
                host = next((taken[s] for s in shas if s in taken), None)
                if host is not None:
                    host["a_plus"] = ",".join(sorted(set(filter(None, host["a_plus"].split(","))) | plus - minus))
                    host["a_minus"] = ",".join(sorted(set(filter(None, host["a_minus"].split(","))) | minus - plus))
                    continue
                ordered = sorted(shas, key=lambda s: self.by_sha[s]["dt"])
                e = self.event(ordered, {s: _pr(self.by_sha[s]) for s in ordered}, lib_code, origin="library", key="+".join(names)[:60],
                               family=fam, role="", kind="replace" if plus - minus and minus - plus else "add" if plus - minus else "remove")
                e.update(a_plus=",".join(sorted(plus - minus)), a_minus=",".join(sorted(minus - plus)), other_clusters=0)
                if e["Delta"] >= MIN_DELTA:
                    out.append(e)
        return out

    def api_lines(self, e: dict) -> int:
        """Added or removed source lines that call an operation of the event's algorithm family."""
        n, tokens = 0, TOKENS[e["family"]]
        families = ("sig",) if e["family"] == "sig" else ("kem", "sym") if e["family"] == "kem" else (e["family"],)
        for sha in e["commits"].split():
            churn = self.numstat(sha)["churn"]
            for f, text in self.patch(sha).items():
                if Path(f).name == "Cargo.toml" or Path(f).name == "go.mod":       # a new or dropped crypto dependency by its name
                    n += any(line[:1] in "+-" and tokens.search(" ".join(dep_names(line[1:]))) for line in text.splitlines()[1:])
                if f not in churn or not tokens.search(text):
                    continue
                for line in text.splitlines()[1:]:
                    if not COSMETIC.match(line[1:]):
                        n += any(K.operation(x, fam, self.c.lang) for x in re.findall(r"(\w+)\s*(?:::<[^>]*>)?\(", line) for fam in families)
        return n

    def origins(self, sha: str, files: tuple = (), stop: frozenset = frozenset()) -> set[str]:
        """SZZ: commits (10 digits) that last changed the source lines which `sha` removes; ends early at a hit in `stop`."""
        cur, at, ranges, found = None, 0, defaultdict(list), set()
        for line in _git(self.mirror, "show", "-U0", "--format=", sha, "--", *files).splitlines():
            if line.startswith("--- "):
                cur = line[6:] if line.startswith("--- a/") else None
            elif line.startswith("@@") and cur:
                m = re.match(r"@@ -(\d+)", line)
                at = int(m.group(1)) if m else 0
            elif line.startswith("-") and cur and at:
                if not COSMETIC.match(line[1:]):       # blank lines, comments, and lone brackets carry no defect
                    ranges[cur] += ["-L", f"{at},{at}"]
                at += 1
        for f, rs in ranges.items():
            if not files and not (Path(f).suffix in loc.EXT[self.c.lang] and self.keep(f)):
                continue
            bl = _git(self.mirror, "blame", "-w", "-l", "-s", *rs[:400], f"{sha}^", "--", f, timeout=600)
            found |= {line.lstrip("^")[:10] for line in bl.splitlines()}
            if found & stop:
                break
        return found

    def aftermath(self, e: dict, window_days: int = WINDOW, max_fixes: int = 400) -> dict:
        shas = set(e["commits"].split())
        files = sorted({f for s in shas for f in self.numstat(s)["churn"]})[:200]
        t1 = pd.Timestamp(e["last"])
        until = t1 + timedelta(days=window_days)
        later = _log(self.mirror, self.c.tag, ["--no-merges", f"--since={e['last']}", f"--until={until.isoformat()}", "--", *files]) if files else []
        later = [r for r in later if r["sha"] not in shas]
        short = {s[:10] for s in shas}
        subj = {self.by_sha[s]["subject"][:60] for s in shas}
        reverts = sum(1 for r in later if REVERT.search(r["subject"] + " " + r["body"]) and
                      (any(s in r["body"] for s in short) or any(t and t in r["subject"] for t in subj)))
        fixes = [r for r in later if FIX.search(r["subject"]) and not self.noise.search(r["subject"])]
        defects = {r["sha"] for r in fixes[:max_fixes] if self.origins(r["sha"], tuple(files), stop=frozenset(short)) & short}
        return {"B_W": len(defects), "R": reverts, "later_commits": len(later), "later_fixes": len(fixes),
                "window_complete": bool(until <= self.head), "fix_commits": " ".join(sorted(defects))}


def run(c: Client, cfg: Config, szz: bool = True):
    m = Miner(c, cfg)
    events = m.spec_events()
    taken = {s: e for e in events for s in e["commits"].split()}
    events += m.library_events(taken)
    events.sort(key=lambda e: (e["first"], e["key"]))
    for i, e in enumerate(events):
        e["event_id"] = f"{c.id}-{i:03d}"
        e["api_lines"] = m.api_lines(e)
        e["confirmed"] = bool(e["api_lines"] or e["a_plus"] or e["a_minus"])
        if szz:
            e.update(m.aftermath(e))
    ev = pd.DataFrame(events)
    if len(ev):
        ev.insert(0, "event_id", ev.pop("event_id"))
    d = OUT / "mining"
    d.mkdir(parents=True, exist_ok=True)
    ev.to_csv(d / f"{c.id}.events.csv", index=False)
    found = {e["key"] for e in events if e["origin"] == "spec" and e["confirmed"]}
    cov = pd.DataFrame([{"client": c.id, "spec": s["id"], "found": s["id"] in found} for s in m.specs if s.get("must")],
                       columns=["client", "spec", "found"])
    cov.to_csv(d / f"{c.id}.coverage.csv", index=False)
    return ev, cov
