"""Calls in the package archives that the Go compiler builds from the pinned sources (inlining off), read with `go tool
objdump` from the relocations. Archives, unlike linked binaries, keep the functions that no main package reaches."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

CALL = re.compile(r"^\s+(\S+\.go):(\d+)\s.*R_CALL:(\S+)")
CLOSURE = re.compile(r"(\.func\d+(\.\d+)*|\.gowrap\d+|\.deferwrap\d+|-fm|-range\d+)+$")


def ssa(sym: str) -> str:
    """Linker symbol to the notation of go/ssa: pkg.(*T).M -> (*pkg.T).M, pkg.T.M -> (pkg.T).M."""
    s = re.sub(r"%([0-9a-f]{2})", lambda m: chr(int(m.group(1), 16)), sym)
    s = CLOSURE.sub("", re.sub(r"\[.*\]", "", s))
    head, _, tail = s.rpartition("/")
    pkg, _, rest = tail.partition(".")
    pkg = f"{head}/{pkg}" if head else pkg
    m = re.match(r"\(\*(\w+)\)\.(\w+)$", rest)
    if m:
        return f"(*{pkg}.{m.group(1)}).{m.group(2)}"
    m = re.match(r"(\w+)\.(\w+)$", rest)
    if m and m.group(1) not in ("init", "glob"):
        return f"({pkg}.{m.group(1)}).{m.group(2)}"
    return f"{pkg}.{rest.split('.')[0]}"


def env(tools: Path) -> dict:
    e = {**os.environ, "GOFLAGS": "-mod=mod -buildvcs=false", "GOWORK": "off", "CGO_ENABLED": "1"}
    cc = sorted(tools.glob("llvm/*/bin/x86_64-w64-mingw32-clang.exe"))
    if os.name == "nt" and cc:          # cgo needs a C compiler; Linux uses the system one
        e["CC"], e["CXX"] = "x86_64-w64-mingw32-clang", "x86_64-w64-mingw32-clang++"     # found on PATH: the Go tool splits CC at spaces
        e["PATH"] = str(cc[0].parent) + os.pathsep + e["PATH"]
    return e


def calls(root: Path, build: Path, tools: Path, keep, log):
    e = env(tools)
    mod = next(l.split()[1] for l in (root / "go.mod").read_text(encoding="utf-8").splitlines() if l.startswith("module "))
    r = subprocess.run(["go", "list", "-e", "-export", "-gcflags=all=-l", "-f", "{{.ImportPath}}|{{.Export}}", "./..."], cwd=root, env=e,
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    log(r.stderr[-3000:])
    root_s = root.resolve().as_posix().lower() + "/"
    for pkg, _, arch in (x.partition("|") for x in r.stdout.splitlines()):
        if not keep((pkg + "/")[len(mod) + 1:] + "x.go"):
            continue
        if not arch:
            log(f"{pkg}: not compiled")
            continue
        q = subprocess.Popen(["go", "tool", "objdump", arch], env=e, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                             encoding="utf-8", errors="replace")
        own = lambda s: re.sub(r"^(\(?\*?)main\.", lambda m: m.group(1) + pkg + ".", s)      # archives call every command `main`
        fn = file = ""
        for line in q.stdout:
            if line.startswith("TEXT "):
                sym, _, path = line[5:].rstrip("\n").partition("(SB) ")
                path = path.replace("\\", "/")
                fn = own(ssa(sym))
                file = path[len(root_s):] if path.lower().startswith(root_s) else ""
                if file:
                    yield {"function": fn, "file": file}
            elif file and "R_CALL:" in line:
                m = CALL.match(line)
                if m and file.endswith(m.group(1).split("/")[-1]):
                    t = own(ssa(m.group(3)))
                    yield {"caller": fn, "callee": t, "file": file, "line": int(m.group(2)), "dyn": False, "argc": 1, "iface": "",
                           "internal": mod in t}
        q.wait()
