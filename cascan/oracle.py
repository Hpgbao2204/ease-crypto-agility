"""Reference inventories from compilers (RQ1).

The compiler of each language already knows the target of every static call, and it records that target with a source
position in its output: class files (Java), assemblies with portable debug symbols (C#), linked binaries (Go), object
files (C++), and the SCIP index of rust-analyzer (Rust). `edges` turns these records into the edge format of the CAScan
front ends, and `inventory.build` derives an inventory from them by the same definition of a crypto site. The difference
between this reference and the CAScan inventory is therefore the extraction error of the front end, and no person labels
a site. Only functions that the compiler processed can be compared; the share of such sites is reported as coverage.

`uncatalogued` addresses the other error source, the catalog itself: it lists every called function of a package that
its publisher classifies as cryptography and that the catalog does not know.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict

import numpy as np
import pandas as pd

from . import catalog as K
from . import analyze, inventory, loc
from .agility import ALG_TOKEN
from .config import OUT, ROOT, Client, Config

TOOLS = ROOT / "tools"
D = OUT / "oracle"
KEEP = ROOT / "results" / "oracle"          # small result tables under version control, read by report.py
JAVA = {"besu": ("org.hyperledger.besu", "besu-"), "teku": ("tech.pegasys.teku", "teku-")}      # package and jar prefixes

# the baseline: a line with an algorithm name, or with a call whose name denotes a cryptographic operation
CALL = re.compile(
    r"\b(?:\w*[Ss]ign(?:_\w+|[A-Z]\w*)?|\w*[Vv]erify\w*|\w*[Rr]ecover\w*|\w*[Aa]ggregate\w*|\w*[Kk]eccak\w*|\w*[Ss][Hh][Aa]_?\d+\w*|"
    r"\w*[Bb]lake\w*|\w*[Rr]ipemd\w*|[Pp]oseidon\w*|Hash\w*|hash\w*|digest|[Ss]crypt|[Pp]bkdf2\w*|\w*[Ee]ncrypt\w*|\w*[Dd]ecrypt\w*|"
    r"[Gg]enerate\w*[Kk]ey\w*|Gen\w*Key\w*|generate|secp256k1_\w+|\w*[Pp]airing\w*|\w*[Cc]ommitment\w*)\s*(?:::<[^>]*>)?\s*\(")
DECL = re.compile(r"^\s*(//|/?\*|#|import\b|use\b|using\b|package\b|func\b|(pub(\([\w:]+\))? )?(async |const |unsafe )*fn\b|"
                  r"(public|private|protected|internal|static|final|override|virtual|abstract|type|struct|class|interface|trait|enum|mod)\b)")


def raw_calls(c: Client, cfg: Config, log):
    if c.lang == "java":
        from .compiled import java
        yield from java.calls(c.path, TOOLS / "dl" / f"{c.id}.zip", *JAVA[c.base])       # the jars of the official release
    elif c.lang == "go":
        from .compiled import golang
        yield from golang.calls(c.path, TOOLS / "build" / c.id, TOOLS, loc.keep_fn(cfg, c), log)
    elif c.lang == "csharp":
        from .compiled import csharp
        yield from csharp.calls(c.path, TOOLS / "build" / c.id, TOOLS, "src/Nethermind/Nethermind.Runner/Nethermind.Runner.csproj", "Nethermind.", log)
    elif c.lang == "cpp":
        from .compiled import cpp
        src = [f.relative_to(c.path).as_posix() for f in loc.source_files(c.path, "cpp", cfg.exclude_dirs, cfg.test_file_re, c.exclude)]
        yield from cpp.calls(c.path, TOOLS / "build" / c.id, TOOLS, [f for f in src if f.endswith(".cpp") and f.startswith("src/")],
                             list(inventory._jsonl(OUT / "cg" / f"{c.id}.fn.jsonl")), log)
    elif c.lang == "rust":
        from .compiled import rust
        yield from rust.calls(c.path, TOOLS / "build" / c.id, TOOLS, list(inventory._jsonl(OUT / "cg" / f"{c.id}.fn.jsonl")), loc.keep_fn(cfg, c), log)
    else:
        raise RuntimeError(f"no compiler records for {c.lang}")


def edges(c: Client, cfg: Config) -> dict:
    """Write the compiler's calls as front-end edges; returns counts and the files that the compiler processed."""
    cat, keep = K.load(), loc.keep_fn(cfg, c)
    D.mkdir(parents=True, exist_ok=True)
    sep = "::" if c.lang in ("rust", "cpp") else "."
    n, files, fns, notes, done, resolved = 0, set(), set(), [], set(), set()
    with open(D / f"{c.id}.edges.jsonl", "w", encoding="utf-8") as fh:
        for r in raw_calls(c, cfg, notes.append):
            if not keep(r["file"]):
                continue
            files.add(r["file"])
            fns.add(r["function"] if "function" in r else r["caller"])
            if "function" in r:
                resolved |= {(r["file"], *x) for x in r.get("resolved", ())}
                continue
            if "callee" in r:         # names already in front-end notation; several binaries link the same function
                key = (r["caller"], r["callee"], r["file"], r["line"])
                if key not in done:
                    done.add(key)
                    fh.write(json.dumps({**{k: v for k, v in r.items() if k != "internal"}, "owned": r["internal"]}) + "\n")
                    n += 1
                continue
            base = {k: r[k] for k in ("caller", "file", "line", "dyn", "argc", "iface")}
            if "names" in r:          # several spellings of one resolved symbol: keep the one that K knows
                out = [f"src:{f}::{q}::{t}" if q else f"src:{f}::{t}" for f, q, t in r["targets"]]
                libs = [f"(ext:{n.rpartition('::')[0]}).{n.rpartition('::')[2]}" if meth else f"ext:{n}" for n, meth in r["names"]]
                hit = next((x for x in libs if cat.match(c.lang, x)), None)
                if hit or not out:
                    out.append(hit or libs[0])
                for v in out:
                    fh.write(json.dumps({**base, "callee": v, "owned": r["client"]}) + "\n")
                    n += 1
                continue
            cls, m = r["cls"].replace("$", sep), r["method"]
            if c.lang == "cpp" and (m == "<init>" or m.startswith("~")):
                continue          # a declared object is not a call expression (see inventory.py)
            lib = "ext:" + (f"{cls}{sep}{m}" if cls else m) if r["static"] or m == "<init>" or not cls else f"(ext:{cls}).{m}"
            named = cat.match(c.lang, lib) is not None
            out = [f"src:{f}::{q}::{t}" if q else f"src:{f}::{t}" for f, q, t in r["targets"] if keep(f)]
            if named or not out:
                out.append(lib)
            for v in out:
                fh.write(json.dumps({**base, "callee": v, "owned": bool(r["targets"])}) + "\n")
                n += 1
    return {"calls": n, "files": files, "functions": fns, "resolved": resolved, "notes": notes}


def compare(c: Client, cfg: Config) -> tuple[dict, pd.DataFrame]:
    """Precision and recall of the CAScan inventory of one client against the inventory from the compiler's calls."""
    e = edges(c, cfg)
    (D / f"{c.id}.log").write_text("\n".join(e["notes"]), encoding="utf-8")
    ref, _ = inventory.build(f"{c.id}@compiled", c.lang, D / f"{c.id}.edges.jsonl", D / "none",
                             "src:" if c.lang != "go" else analyze.go_module_path(c.path)[:-1],
                             loc.keep_fn(cfg, c), anchor_client=c.base)
    tool = pd.read_csv(OUT / "inventory" / f"{c.id}.csv", keep_default_na=False)
    if c.lang == "go":       # the linker drops unreachable functions, and an interface call leaves no symbol in machine code
        base = tool["fn"].map(lambda f: re.sub(r"(\$\d+)+$", "", f))
        inside = tool[base.isin(e["functions"]) & ~tool["dyn"].astype(bool)]
    else:
        inside = tool[tool["file"].isin(e["files"])]
    if c.lang == "rust":     # a call that type inference left open is not evidence against the tool
        leaf = inside["api"].map(lambda s: {re.split(r"::|\.", x)[-1] for x in s.split("|")})
        inside = inside[[any((f, ln, x) in e["resolved"] for x in ls) for f, ln, ls in zip(inside["file"], inside["line"], leaf)]]
    rows = match(inside, ref)
    grep = baseline(c, e["files"], inside, ref, tool)
    d = pd.DataFrame(rows)
    d.insert(0, "client", c.id)
    tp = int((d["verdict"] == "both").sum())
    return {"client": c.id, "lang": c.lang, "compiler_calls": e["calls"], "tool_sites": len(tool), "checked": len(inside),
            "reference_sites": len(ref), "tp": tp, "fp": int((d["verdict"] == "tool only").sum()),
            "fn": int((d["verdict"] == "compiler only").sum()),
            "alg_agree": int(d.loc[d["verdict"] == "both", "same_alg"].sum()), **grep}, d


def baseline(c: Client, files: set, inside: pd.DataFrame, ref: pd.DataFrame, tool: pd.DataFrame) -> dict:
    """Keyword search on the same files against the same reference. Lines of sites that could not be checked are left out."""
    left_out = set(zip(tool["file"], tool["line"])) - set(zip(inside["file"], inside["line"]))
    want, tp, hits = defaultdict(set), 0, 0
    for r in ref.itertuples():
        want[r.file].add(r.line)
    for f in files:
        for i, line in enumerate((c.path / f).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if not DECL.match(line) and (CALL.search(line) and ALG_TOKEN.search(line)) and (f, i) not in left_out:
                hits += 1
                near = next((x for x in (i, i + 1, i - 1) if x in want[f]), None)
                if near:
                    want[f].discard(near)
                    tp += 1
    return {"grep_hits": hits, "grep_tp": tp, "grep_lines": len(set(zip(ref["file"], ref["line"])))}


def match(tool: pd.DataFrame, ref: pd.DataFrame, slack: int = 6) -> list[dict]:
    """One-to-one match of sites of one file and family within `slack` lines, because compilers number a multi-line call by
    its first or last line; what is left matches inside one function when the called name is the same."""
    pairs, by = [], defaultdict(list)
    for j, r in enumerate(ref.itertuples()):
        by[(r.file, r.family)].append((j, r))
    for i, t in enumerate(tool.itertuples()):
        for j, r in by[(t.file, t.family)]:
            if abs(t.line - r.line) <= slack:
                pairs.append((abs(t.line - r.line), t.alg != r.alg, i, j))
    ti, rj = {}, {}
    for dl, _, i, j in sorted(pairs):
        if i not in ti and j not in rj:
            ti[i], rj[j] = j, i
    last = lambda s: re.split(r"::|\.", re.sub(r"(\$\d+)+$", "", s))[-1]
    rest = defaultdict(list)           # a long statement has one line in the debug information: same function and callee
    for j, r in enumerate(ref.itertuples()):
        if j not in rj:
            rest[(r.file, r.family, last(r.fn))].append((j, r))
    for i, t in enumerate(tool.itertuples()):
        for j, r in rest[(t.file, t.family, last(t.fn))] if i not in ti else ():
            if j not in rj and {last(x) for x in t.api.split("|")} & {last(x) for x in r.api.split("|")}:
                ti[i], rj[j] = j, i
                break
    T, R, out = list(tool.itertuples()), list(ref.itertuples()), []
    for i, t in enumerate(T):
        r = R[ti[i]] if i in ti else None
        out.append({"verdict": "both" if r else "tool only", "file": t.file, "line": t.line, "family": t.family, "alg": t.alg,
                    "api": t.api, "fn": t.fn, "compiler_line": r.line if r else "", "compiler_alg": r.alg if r else "",
                    "compiler_api": r.api if r else "", "same_alg": bool(r and set(r.alg.split("|")) & set(t.alg.split("|")))})
    for j, r in enumerate(R):
        if j not in rj:
            out.append({"verdict": "compiler only", "file": r.file, "line": r.line, "family": r.family, "alg": "", "api": "", "fn": r.fn,
                        "compiler_line": r.line, "compiler_alg": r.alg, "compiler_api": r.api, "same_alg": False})
    return out


# ---------------------------------------------------------------- completeness of the catalog
DECLARED = {        # packages that their publisher presents as cryptography; Rust asks the crate's own categories
    "go": re.compile(r"(crypto/|golang\.org/x/crypto/)"),
    "java": re.compile(r"(java\.security|javax\.crypto|org\.bouncycastle)\."),
    "csharp": re.compile(r"System\.Security\.Cryptography\."),
}


def crypto_crates() -> set[str]:
    """Crates whose Cargo.toml on crates.io lists the category `cryptography`."""
    out = set()
    for f in (TOOLS / "cargo" / "registry" / "src").glob("*/*/Cargo.toml"):
        m = re.search(r"^categories\s*=\s*\[(.*?)\]", f.read_text(encoding="utf-8", errors="replace"), re.S | re.M)
        if m and '"cryptography' in m.group(1):
            out.add(re.sub(r"-\d+\.\d+.*$", "", f.parent.name).replace("-", "_"))
    return out


def uncatalogued(c: Client) -> pd.DataFrame:
    """Calls of cryptographic operations in declared crypto packages that no rule of K covers, one row per call site."""
    cat = K.load()
    crates = crypto_crates() if c.lang == "rust" else set()
    rx, rows = DECLARED.get(c.lang), {}
    for e in inventory._jsonl(D / f"{c.id}.edges.jsonl"):
        if e["callee"].startswith("src:"):
            continue
        name = K._strip_receiver(e["callee"]).replace("ext:", "").replace("*", "")
        if not (name.split("::")[0] in crates if c.lang == "rust" else rx and rx.match(name)):
            continue
        if any(r.match(name) for r, _ in cat.rules.get(c.lang, ())):
            continue
        leaf = re.split(r"::|\.", name)[-1]
        ops = {f: K.operation(leaf, f, c.lang, e["callee"].startswith("(")) for f in ("sig", "kem", "sym", "hash", "kdf")}
        op = "init" if K.CTOR.match(K._snake(leaf)) else next((o for o in ops.values() if o), None)
        if c.lang == "rust" and (op == "init" or op == "keygen" and "key" not in leaf or re.search(r"block|code|commit", leaf)):
            continue         # crates.io files whole EVM and type libraries under cryptography; keep their crypto operations
        if op and op not in ("commit", "params", "derive"):       # these words also name database and block operations
            rows[(e["caller"], e["file"], e["line"])] = {"client": c.id, "file": e["file"], "line": e["line"], "fn": e["caller"], "api": name, "op": op}
    return pd.DataFrame(rows.values(), columns=["client", "file", "line", "fn", "api", "op"])


def ratio(a: int, b: int) -> dict:
    """Share with its 95% Wilson interval."""
    if not b:
        return {"p": None, "n": 0}
    p, z = a / b, 1.96
    mid, half = (p + z * z / 2 / b) / (1 + z * z / b), z * np.sqrt(p * (1 - p) / b + z * z / 4 / b / b) / (1 + z * z / b)
    return {"p": round(p, 4), "lo": round(mid - half, 4), "hi": round(mid + half, 4), "n": b}


def pooled(s: pd.DataFrame) -> dict:
    t = s[["tp", "fp", "fn", "alg_agree", "grep_hits", "grep_tp", "grep_lines", "checked", "tool_sites"]].sum()
    return {"precision": ratio(int(t.tp), int(t.tp + t.fp)), "recall": ratio(int(t.tp), int(t.tp + t.fn)),
            "same_algorithm": ratio(int(t.alg_agree), int(t.tp)), "coverage": ratio(int(t.checked), int(t.tool_sites)),
            "grep_precision": ratio(int(t.grep_tp), int(t.grep_hits)), "grep_recall": ratio(int(t.grep_tp), int(t.grep_lines))}


def run(cfg: Config, ids=(), log=print) -> dict:
    """Check the given releases (default: all for which tools/ holds compiler output) and rewrite results/oracle/."""
    KEEP.mkdir(parents=True, exist_ok=True)
    old = {n: pd.read_csv(KEEP / f"{n}.csv", keep_default_na=False) if (KEEP / f"{n}.csv").exists() else pd.DataFrame() for n in ("clients", "sites", "uncatalogued")}
    new = {n: [] for n in old}
    done = []
    for c in [cfg.get(i) for i in ids] or [*cfg.clients, *cfg.older]:
        if not ids and c.lang == "rust" and not (TOOLS / "build" / c.id / "index.scip").exists():
            log(f"oracle {c.id}: no index, skipped (large workspaces need more memory; name the client to build one)", flush=True)
            continue
        try:
            if not (OUT / "inventory" / f"{c.id}.csv").exists():
                analyze.analyze(c, cfg, cgo=True)
            s, d = compare(c, cfg)
            u = uncatalogued(c)
            lib = sum(1 for e in inventory._jsonl(D / f"{c.id}.edges.jsonl") if e["callee"].startswith(("ext:", "(ext:")) or c.lang == "go" and not e["owned"]
                      if K.load().match(c.lang, e["callee"]))
        except Exception as ex:
            log(f"oracle {c.id}: not checked: {type(ex).__name__}: {str(ex)[:200]}", flush=True)
            continue
        done.append(c.id)
        rel = "pinned" if "@" not in c.id else c.id.split("@")[1]
        new["clients"].append({**s, "client": c.base, "release": rel, "tag": c.tag, "library_calls": lib, "uncatalogued": len(u)})
        new["sites"].append(d.assign(client=c.base, release=rel).drop(columns=["fn"]))
        new["uncatalogued"].append(u.assign(client=c.base, release=rel).drop(columns=["fn"]))
        log(f"oracle {c.id}: P {s['tp']}/{s['tp'] + s['fp']} R {s['tp']}/{s['tp'] + s['fn']}, {len(u)} uncatalogued", flush=True)
    out = {}
    for n, frames in new.items():
        o = old[n]
        if len(o):
            o = o[~(o["client"].astype(str) + "@" + o["release"].astype(str)).isin({i if "@" in i else i + "@pinned" for i in done})]
        out[n] = pd.concat([o, *([pd.DataFrame(frames)] if n == "clients" else frames)], ignore_index=True)
        out[n].to_csv(KEEP / f"{n}.csv", index=False)
    s = out["clients"]
    s["release"] = s["release"].astype(str)
    held = s[s["release"] == cfg.heldout]
    u = held if len(held) else s
    res = {"held_out": {"releases": len(held), **pooled(held), "by_language": {k: pooled(g) for k, g in held.groupby("lang")}} if len(held) else None,
           "all_releases": {r: pooled(g) for r, g in s.groupby("release")},
           "catalog_completeness": ratio(int(u["library_calls"].sum()), int(u["library_calls"].sum() + u["uncatalogued"].sum()))}
    (KEEP / "summary.json").write_text(json.dumps(res, indent=1))
    return res
