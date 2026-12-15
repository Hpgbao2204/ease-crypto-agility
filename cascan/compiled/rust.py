"""Calls in the SCIP index that rust-analyzer writes after name resolution and type inference of a Cargo workspace.

SCIP stores every occurrence of a symbol with its position. An occurrence counts as a call when the symbol is a function
or method and an argument list follows it in the source. Procedural macros and build scripts are off, so code that they
generate, and calls whose receiver type depends on it, stay unresolved and lower the coverage."""
from __future__ import annotations

import bisect
import json
import os
import re
import subprocess
from collections import defaultdict
from pathlib import Path


SETTINGS = {"cargo": {"buildScripts": {"enable": False}, "cfgs": ["!test"]}, "procMacro": {"enable": False}, "checkOnSave": False}


def index(root: Path, build: Path, tools: Path, log) -> Path:
    """Index a workspace once. rust-analyzer keeps the whole workspace in memory: Reth needs about 10 GB, larger ones more."""
    out = build / "index.scip"
    if out.exists() and out.stat().st_size:
        return out
    build.mkdir(parents=True, exist_ok=True)
    exe = next((str(p) for p in (tools / "ra" / "ra-bigstack.exe", tools / "ra" / "rust-analyzer.exe", tools / "ra" / "rust-analyzer") if p.exists()),
               "rust-analyzer")
    conf = build / "ra.json"
    conf.write_text(json.dumps(SETTINGS))
    e = {**os.environ, "CARGO_HOME": str(tools / "cargo"), "RUSTUP_TOOLCHAIN": "stable"}
    target = "x86_64-pc-windows-msvc" if os.name == "nt" else "x86_64-unknown-linux-gnu"
    r = subprocess.run(["cargo", "fetch", "--locked", "--target", target], cwd=root, env=e, capture_output=True, text=True, encoding="utf-8", errors="replace")
    log(r.stderr[-500:])
    with open(build / "ra.log", "w", encoding="utf-8") as fh:
        subprocess.run([exe, "scip", str(root), "--output", str(out), "--config-path", str(conf), "--exclude-vendored-libraries", "--num-threads", "4"],
                       env=e, stdout=fh, stderr=subprocess.STDOUT)
    if not out.exists() or not out.stat().st_size:
        raise RuntimeError(f"rust-analyzer wrote no index, see {build / 'ra.log'}")
    return out


def _varint(b, i):
    x = s = 0
    while True:
        c = b[i]
        i += 1
        x |= (c & 127) << s
        if c < 128:
            return x, i
        s += 7


def fields(b):
    """(field number, value) pairs of one protobuf message; length-delimited values stay bytes."""
    i, n = 0, len(b)
    while i < n:
        k, i = _varint(b, i)
        if k & 7 == 0:
            v, i = _varint(b, i)
        elif k & 7 == 2:
            ln, i = _varint(b, i)
            v = b[i:i + ln]
            i += ln
        elif k & 7 == 1:
            v, i = b[i:i + 8], i + 8
        else:
            v, i = b[i:i + 4], i + 4
        yield k >> 3, v


def documents(path: Path):
    """(relative path, [(line, column, end column, symbol, is definition)], {symbol: inferred or declared type text})"""
    for f, doc in fields(memoryview(path.read_bytes())):
        if f != 2:
            continue
        rel, occ, types = "", [], {}
        for g, v in fields(doc):
            if g == 1:
                rel = bytes(v).decode()
            elif g == 2:
                rng, sym, role = [], "", 0
                for h, w in fields(v):
                    if h == 1:
                        i = 0
                        while i < len(w):
                            x, i = _varint(w, i)
                            rng.append(x)
                    elif h == 2:
                        sym = bytes(w).decode()
                    elif h == 3:
                        role = w
                if len(rng) in (3, 4):
                    occ.append((rng[0], rng[1], rng[-1], sym, bool(role & 1)))
            elif g == 3:
                sym = text = ""
                for h, w in fields(v):
                    if h == 1:
                        sym = bytes(w).decode()
                    elif h == 7:
                        text = next((bytes(x).decode("utf-8", "replace") for k, x in fields(w) if k == 5), "")
                m = re.match(r"(?:pub(?:\([^)]*\))? )?(?:let )?(?:mut )?\w+: (.+)", text, re.S)
                if m:
                    types[sym] = m.group(1)
        yield rel, occ, types


DESC = re.compile(r"`((?:[^`]|``)*)`|([\w+\-$]+)|(impl#)|([/#.:!()\[\]])")


def parse(sym: str) -> dict | None:
    """{'path': crate and modules, 'type': implementing or declaring type, 'trait': trait, 'name': item, 'fn': bool}"""
    p = sym.split(" ", 4)
    if len(p) < 5 or p[0] != "rust-analyzer":
        return None
    crate, d = p[2].replace("-", "_"), p[4]
    is_fn = d.endswith("().") or re.search(r"\(\+?\d+\)\.$", d) is not None
    d = re.sub(r"\([^()]*\)\.$", "", d)
    impl = re.search(r"impl#((?:\[(?:`(?:[^`]|``)*`|[^\[\]`]*)\])+)", d)
    typ = trait = ""
    if impl:
        args = [re.sub(r"<.*", "", a.strip("`").strip("&").removeprefix("mut ").removeprefix("dyn ")).split("::")[-1]
                for a in re.findall(r"\[(`(?:[^`]|``)*`|[^\[\]`]*)\]", impl.group(1))]
        typ, trait = args[0], args[1] if len(args) > 1 else ""
        head, rest = d[:impl.start()], d[impl.end():]
    else:
        head, _, rest = d.rpartition("/")
        head += "/"
        if "#" in rest:
            typ, rest = rest.split("#", 1)
    mods = [m.strip("`") for m in head.split("/") if m.strip("`")]
    return {"path": "::".join([crate, *[m for m in mods if m != "crate"]]), "type": typ.strip("`"), "trait": trait, "name": rest.strip("`.#!:"), "fn": is_fn}


# the digest crates expose their hashers as aliases of a generic wrapper around a core type
CORES = [(r"Sha256VarCore|OidSha256", "sha2::Sha256"), (r"Sha512VarCore|OidSha512", "sha2::Sha512"), (r"Keccak256Core", "sha3::Keccak256"),
         (r"Sha3_256Core", "sha3::Sha3_256"), (r"Ripemd160Core", "ripemd::Ripemd160"), (r"Blake2[bs]VarCore", "blake2::Blake2b")]
RECEIVER = re.compile(r"(\w+)(?:\(\))?\s*\.\s*$")


def spellings(path: str, typ: str, name: str) -> list[str]:
    """A symbol under its defining path and under its crate root, where most crates re-export their API."""
    parts = [p for p in path.split("::") if p != "lib"]
    tail = [typ, name] if typ else [name]
    out = ["::".join([*parts, *tail])]
    if len(parts) > 1:
        out.append("::".join([parts[0], *tail]))
    return out


CALLED = re.compile(r"\s*(?:::\s*<[^;{}()]*?>\s*)?\(")


def calls(root: Path, build: Path, tools: Path, fns: list[dict], keep, log):
    """`fns` is the front end's function table: it maps a line to the enclosing function and leaves out test code."""
    table = defaultdict(list)
    for f in fns:
        if f["name"] != "<static>":
            table[f["file"]].append((f["line"], f["end"], f["fn"]))
    for v in table.values():
        v.sort()

    def enclosing(rel, line):
        v = table.get(rel, [])
        i = bisect.bisect_right(v, (line, 1 << 30, "")) - 1
        while i >= 0:
            if v[i][1] >= line:
                return v[i][2]
            i -= 1
            if i < 0 or line - v[i][0] > 5000:
                break
        return ""
    cache: dict = {}

    def info(sym):
        if sym not in cache:
            cache[sym] = parse(sym)
        return cache[sym]
    docs, where, impls, declared = {}, {}, defaultdict(set), {}
    for rel, occ, types in documents(index(root, build, tools, log)):
        rel = rel.replace("\\", "/")
        docs[rel] = (occ, types)
        declared.update({k: v for k, v in types.items() if not k.startswith("local ")})
        for line, _, _, sym, is_def in occ:
            s = info(sym) if is_def else None
            if s and s["fn"]:
                where[sym] = (rel, line + 1)
                if s["trait"]:
                    impls[(s["trait"], s["name"])].add(sym)

    def target(sym):
        rel, line = where[sym]
        fn = enclosing(rel, line)
        if not fn or not keep(rel):
            return None
        tail = fn[4:].partition("::")[2]
        q, _, m = tail.rpartition("::")
        return rel, q, m
    total = 0
    for rel, (occ, types) in docs.items():
        if not keep(rel) or not rel.endswith(".rs") or rel not in table:
            continue
        yield {"function": "", "file": rel, "resolved": {(line + 1, (info(s) or {}).get("name")) for line, _, _, s, d in occ if not d}}
        src = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        at = {(l, e): s for l, _, e, s, _ in occ}
        seen = {}                 # type name -> its resolved path in this file
        for *_, sym, _ in occ:
            s = info(sym)
            if s and s["type"] and not s["name"] and not s["trait"]:
                seen.setdefault(s["type"], s["path"])
        for line, col, end, sym, is_def in occ:
            s = info(sym)
            if is_def or s is None or not s["fn"] or line >= len(src):
                continue
            # columns count UTF-8 code units; the rest of the statement may continue on the next line
            raw = src[line].encode()
            after = raw[end:].decode("utf-8", "replace") + " " + (src[line + 1] if line + 1 < len(src) else "")
            before = raw[:col].decode("utf-8", "replace").rstrip()
            if not CALLED.match(after):
                continue
            fn = enclosing(rel, line + 1)
            if not fn:
                continue
            total += 1
            names = []
            before = re.sub(r"::\s*<[^<>]*>::$", "::", before)
            if before.endswith("::"):            # Type::function: the written type after resolution of aliases and imports
                q = info(at.get((line, len(before[:-2].encode())), ""))
                if q and q["type"] and not q["name"]:
                    names = [(n, False) for n in spellings(q["path"], q["type"], s["name"])]
            elif before.endswith("."):           # value.method(): the inferred type of a variable, the declared type of a field
                m = RECEIVER.search(before)
                r = at.get((line, len(before[:m.end(1)].encode())), "") if m else ""
                text = types.get(r) or declared.get(r, "")
                core = next((t for p, t in CORES if re.search(p, text)), "")
                if core:
                    names.append((f"{core}::{s['name']}", True))
                else:
                    names += [(n, True) for t in re.findall(r"\b[A-Z]\w*", text)[:3] if t in seen for n in spellings(seen[t], t, s["name"])]
            method = before.endswith(".")
            names = [(n, m) for n, m in names if s["trait"] or where.get(sym) is None or not s["type"]] if s["path"].split("::")[0] != "core" else []
            names = [(n, method) for n in spellings(s["path"], "" if s["trait"] and len(s["type"]) == 1 else s["type"], s["name"])] + names
            if s["trait"]:
                names += [(n, method) for n in spellings(s["path"], s["trait"], s["name"])]
            own = where.get(sym)
            targets, dyn = [], False
            if own:
                t = target(sym)
                targets = [t] if t else []
                if s["type"] and not s["trait"] and impls.get((s["type"], s["name"])):       # a trait method: any implementation
                    dyn = True
                    targets += [x for x in map(target, sorted(impls[(s["type"], s["name"])])) if x][:40]
            rest = after[CALLED.match(after).end():].lstrip()
            yield {"caller": fn, "names": names, "file": rel, "line": line + 1, "dyn": dyn, "argc": 0 if rest.startswith(")") else 1,
                   "iface": s["type"] if dyn else "", "targets": targets, "client": bool(own)}
    log(f"{total} resolved calls in {len(docs)} documents")
