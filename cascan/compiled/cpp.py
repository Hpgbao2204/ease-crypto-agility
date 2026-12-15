"""Calls in the object files that clang compiles from the pinned C++ sources (no optimization, hence no inlining), read
with llvm-objdump from the relocations and the DWARF line table. Files that need a missing dependency are skipped and
lower the coverage."""
from __future__ import annotations

import os
import re
import subprocess
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CONFIG = """#ifndef BITCOIN_CONFIG_H
#define BITCOIN_CONFIG_H
#define CLIENT_VERSION_BUILD 0
#define CLIENT_VERSION_IS_RELEASE true
#define CLIENT_VERSION_MAJOR 0
#define CLIENT_VERSION_MINOR 0
#define COPYRIGHT_HOLDERS "x"
#define COPYRIGHT_HOLDERS_FINAL "x"
#define COPYRIGHT_HOLDERS_SUBSTITUTION "x"
#define COPYRIGHT_YEAR 2026
#define ENABLE_WALLET 1
#define HAVE_DECL_FORK {posix}
#define HAVE_DECL_PIPE2 {posix}
#define HAVE_DECL_SETSID {posix}
#define HAVE_O_CLOEXEC {posix}
#define CLIENT_BUGREPORT "x"
#define CLIENT_NAME "x"
#define CLIENT_URL "x"
#define CLIENT_VERSION_STRING "x"
#endif
"""
INCLUDE = ("src", "src/leveldb/include", "src/leveldb/helpers", "src/univalue/include", "src/secp256k1/include", "src/minisketch/include",
           "src/crc32c/include")


def strip(sig: str) -> str:
    """Qualified name of a demangled symbol, without parameters, template arguments, and return type."""
    out, depth = [], 0
    sig = sig.replace("(anonymous namespace)::", "").replace("operator()", "operator_call").replace("operator<<", "operator_shl") \
        .replace("operator>>", "operator_shr").replace("operator<=>", "operator_cmp").replace("operator<", "operator_lt").replace("operator>", "operator_gt")
    for ch in sig:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif depth == 0:
            if ch == "(":
                break
            out.append(ch)
    return "".join(out).split(" ")[-1].replace("[abi:cxx11]", "")


def calls(root: Path, build: Path, tools: Path, files: list[str], fns: list[dict], log):
    """`files` are the .cpp files in scope; `fns` is the front end's function table, which locates definitions."""
    bins = sorted(tools.glob("llvm/*/bin"))
    ext = ".exe" if os.name == "nt" else ""
    cxx = str(bins[0] / f"clang++{ext}") if bins else "clang++"
    filt = str(bins[0] / f"llvm-cxxfilt{ext}") if bins else "llvm-cxxfilt"
    dump = str(bins[0] / f"llvm-objdump{ext}") if bins else "llvm-objdump"
    (build / "inc").mkdir(parents=True, exist_ok=True)
    (build / "inc" / "config").mkdir(exist_ok=True)
    for name in ("bitcoin-build-config.h", "config/bitcoin-config.h"):       # the second name is that of releases before v28
        text = CONFIG.replace("{posix}", "0" if os.name == "nt" else "1")
        if name.startswith("config/"):
            text = text.replace("CLIENT_NAME", "PACKAGE_NAME").replace("CLIENT_URL", "PACKAGE_URL").replace("CLIENT_BUGREPORT", "PACKAGE_BUGREPORT") \
                .replace("CLIENT_VERSION_STRING", "PACKAGE_VERSION")
        (build / "inc" / name).write_text(text)
    inc = [str(build / "inc")] + [str(root / i) for i in INCLUDE] + [str(p) for p in (tools / "src").glob("boost_*")]
    inc += [str(p / "include") for p in (tools / "src").glob("libevent-*")] + [str(p / "WIN32-Code/nmake") for p in (tools / "src").glob("libevent-*")
                                                                             if os.name == "nt"]
    win = ["-DWIN32", "-D_WIN32_WINNT=0x0A00", "-DNOMINMAX", "-DWIN32_LEAN_AND_MEAN", "-D_MT"] if os.name == "nt" else []

    def one(rel: str):
        obj = build / (rel.replace("/", "_") + ".o")
        if not obj.exists():
            r = subprocess.run([cxx, "-std=c++20", "-O0", "-g", "-w", "-c", "-DHAVE_CONFIG_H", "-include", "atomic", *win, *(f"-I{i}" for i in inc), str(root / rel), "-o", str(obj)],
                               capture_output=True, text=True, encoding="utf-8", errors="replace")
            if r.returncode:
                err = next((x for x in r.stderr.splitlines() if "error:" in x), "")
                log(f"{rel}: not compiled: {err[-160:]}")
                return rel, ""
        return rel, subprocess.run([dump, "-dr", "-l", "--no-show-raw-insn", "--no-leading-addr", "-C", str(obj)], capture_output=True, text=True,
                                   encoding="utf-8", errors="replace").stdout
    at = defaultdict(list)
    for f in fns:
        tail = f["fn"][4:].partition("::")[2]
        at[tail].append(f["file"])
        at["::".join(tail.split("::")[-2:])].append(f["file"])
    base = root.resolve().as_posix().lower() + "/"
    found = {}                # (caller, symbol, file, line), each once: headers are compiled into many objects
    with ThreadPoolExecutor(os.cpu_count() or 4) as ex:
        for rel, text in ex.map(one, files):
            if text:
                yield {"function": "", "file": rel}
            file, line = "", 0
            fn = ""
            for s in text.splitlines():
                if s.startswith("; "):
                    m = re.match(r"; (.+):(\d+)(?: \(discriminator.*\))?$", s)
                    if m:
                        p = os.path.normpath(m.group(1)).replace("\\", "/")
                        file, line = (p[len(base):] if p.lower().startswith(base) else ""), int(m.group(2))
                elif s.startswith("<") and s.endswith(">:"):
                    fn = strip(s[1:-2])
                elif "IMAGE_REL_AMD64_REL32" in s or "R_X86_64_PLT32" in s:
                    name = s.split(None, 2)[2] if s.split()[0].isalnum() and len(s.split(None, 2)) > 2 else s.split(None, 1)[1]
                    if file and fn:
                        found[(fn, re.sub(r"[-+]0x\w+$", "", name).removeprefix("__imp_"), file, line)] = None
    syms = sorted({k[1] for k in found})
    plain = subprocess.run([filt], input="\n".join(syms), capture_output=True, text=True, encoding="utf-8").stdout.splitlines()
    name_of = {a: strip(b) for a, b in zip(syms, plain)}
    for fn, sym, file, line in found:
        q = name_of[sym]
        if not q or q.startswith((".", "std::", "__")):
            continue
        cls, _, m = q.rpartition("::")
        d = set(at.get(q, ())) or set(at.get("::".join(q.split("::")[-2:]), ()))
        if cls and cls.split("::")[-1] == m:
            m = "<init>"
        yield {"caller": f"src:{file}::{fn}", "cls": cls, "method": m, "file": file, "line": line, "dyn": False, "argc": 1, "iface": "",
               "static": True, "targets": [(x, cls, cls.split("::")[-1] if m == "<init>" else m) for x in sorted(d)]}
