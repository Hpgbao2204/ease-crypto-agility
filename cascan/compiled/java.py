"""Calls in the class files of an official Java release, with the source line that javac recorded for each call."""
from __future__ import annotations

import io
import struct
import zipfile
from collections import defaultdict
from pathlib import Path

# operand bytes of every opcode; wide, tableswitch, and lookupswitch are handled separately
LEN = [0] * 256
for lo, hi, n in ((16, 16, 1), (17, 17, 2), (18, 18, 1), (19, 20, 2), (21, 25, 1), (54, 58, 1), (132, 132, 2), (153, 168, 2),
                  (169, 169, 1), (178, 184, 2), (185, 186, 4), (187, 187, 2), (188, 188, 1), (189, 189, 2), (192, 193, 2),
                  (197, 197, 3), (198, 199, 2), (200, 201, 4)):
    for o in range(lo, hi + 1):
        LEN[o] = n


class ClassFile:
    """The parts of a class file that calls need: names, superclass, interfaces, methods with code and line table."""

    def __init__(self, data: bytes):
        r = io.BytesIO(data)
        u1 = lambda: r.read(1)[0]
        u2 = lambda: struct.unpack(">H", r.read(2))[0]
        u4 = lambda: struct.unpack(">I", r.read(4))[0]
        if u4() != 0xCAFEBABE:
            raise ValueError("not a class file")
        u4()
        n, cp, i = u2(), {}, 1
        while i < n:
            t = u1()
            if t == 1:
                cp[i] = r.read(u2()).decode("utf-8", "replace")
            elif t in (7, 8, 16, 19, 20):
                cp[i] = (t, u2())
            elif t in (9, 10, 11, 12, 17, 18):
                cp[i] = (t, u2(), u2())
            elif t in (3, 4):
                r.read(4)
            elif t in (5, 6):
                r.read(8)
                i += 1
            elif t == 15:
                r.read(3)
            i += 1
        cls = lambda k: cp[cp[k][1]].replace("/", ".") if k else ""
        flags = u2()
        self.interface = bool(flags & 0x0200)
        self.name, self.super = cls(u2()), cls(u2())
        self.interfaces = [cls(u2()) for _ in range(u2())]
        self.source, self.methods = "", []

        def attributes():
            return [(cp[u2()], r.read(u4())) for _ in range(u2())]
        for _ in range(u2()):
            r.read(6)
            attributes()
        for _ in range(u2()):
            acc, name, desc = u2(), cp[u2()], cp[u2()]
            calls, code = [], dict(attributes()).get("Code")
            if code:
                calls = self._calls(code, cp, cls)
            self.methods.append((name, desc, acc, calls))
        for k, v in attributes():
            if k == "SourceFile":
                self.source = cp[struct.unpack(">H", v)[0]]

    @staticmethod
    def _calls(code: bytes, cp, cls):
        n = struct.unpack(">I", code[4:8])[0]
        body, p = code[8:8 + n], 8 + n
        p += 2 + 8 * struct.unpack(">H", code[p:p + 2])[0]
        lines = []
        for _ in range(struct.unpack(">H", code[p:p + 2])[0]):
            a, ln = struct.unpack(">HI", code[p + 2:p + 8])
            if cp[a] == "LineNumberTable":
                q = p + 8
                for j in range(struct.unpack(">H", code[q:q + 2])[0]):
                    lines.append(struct.unpack(">HH", code[q + 2 + 4 * j:q + 6 + 4 * j]))
            p += 6 + ln
        lines.sort()
        out, pc = [], 0
        while pc < n:
            op = body[pc]
            if 182 <= op <= 185:
                _, c, nt = cp[struct.unpack(">H", body[pc + 1:pc + 3])[0]]
                line = max((x for x in lines if x[0] <= pc), default=(0, 0))[1]
                out.append((op, cls(c), cp[cp[nt][1]], cp[cp[nt][2]], line))
            if op == 170:
                q = (pc + 4) & ~3
                lo, hi = struct.unpack(">ii", body[q + 4:q + 12])
                pc = q + 12 + 4 * (hi - lo + 1)
            elif op == 171:
                q = (pc + 4) & ~3
                pc = q + 8 + 8 * struct.unpack(">i", body[q + 4:q + 8])[0]
            elif op == 196:
                pc += 6 if body[pc + 1] == 132 else 4
            else:
                pc += 1 + LEN[op]
        return out


def n_args(desc: str) -> int:
    i, n = 1, 0
    while desc[i] != ")":
        while desc[i] == "[":
            i += 1
        i = desc.index(";", i) + 1 if desc[i] == "L" else i + 1
        n += 1
    return n


def load(archive: Path, prefix: str, jar_prefix: str) -> dict[str, ClassFile]:
    out = {}
    with zipfile.ZipFile(archive) as z:
        for name in z.namelist():
            base = name.rsplit("/", 1)[-1]
            if base.endswith(".jar") and base.startswith(jar_prefix):
                with zipfile.ZipFile(io.BytesIO(z.read(name))) as j:
                    for e in j.namelist():
                        if e.endswith(".class") and e.startswith(prefix.replace(".", "/")):
                            c = ClassFile(j.read(e))
                            out.setdefault(c.name, c)
    return out


def calls(root: Path, archive: Path, prefix: str, jar_prefix: str):
    """Yield records {caller, callee, file, line, dyn, iface, targets} for every call in a client class.

    `callee` is `package.Class.method`; `targets` lists the client methods that may run (the method itself, or, for an
    interface or abstract receiver, its implementations) as (source file, class, method)."""
    cs = load(archive, prefix, jar_prefix)
    files = defaultdict(list)
    for p in root.rglob("*.java"):
        files[p.name].append(p.relative_to(root).as_posix())

    def file_of(c: ClassFile) -> str:
        tail = (c.name.rsplit(".", 1)[0].replace(".", "/") + "/" if "." in c.name else "") + c.source
        hits = [f for f in files.get(c.source, ()) if f.endswith("/" + tail)]
        return hits[0] if len(hits) == 1 else ""
    where = {n: file_of(c) for n, c in cs.items()}
    short = lambda n: n.rsplit(".", 1)[-1]
    subs = defaultdict(set)
    for c in cs.values():
        for s in (c.super, *c.interfaces):
            if s in cs:
                subs[s].add(c.name)
    concrete = {n: {m[0] for m in c.methods if not m[2] & 0x0400} for n, c in cs.items()}

    def resolve(cn: str, m: str):
        """Declaring class of m, searching the supertypes."""
        seen, todo = set(), [cn]
        while todo:
            x = todo.pop(0)
            if x in seen or x not in cs:
                continue
            seen.add(x)
            if any(y[0] == m for y in cs[x].methods):
                return x
            todo += [cs[x].super, *cs[x].interfaces]
        return cn

    def below(cn: str):
        seen, todo = set(), [cn]
        while todo:
            x = todo.pop()
            for y in subs.get(x, ()):
                if y not in seen:
                    seen.add(y)
                    todo.append(y)
        return seen

    def qual(cn: str) -> str:
        return short(cn).replace("$", "::")

    for c in cs.values():
        f = where[c.name]
        if not f:
            continue
        outer = qual(c.name).split("::")
        outer = "::".join(x for x in outer if not x.isdigit())
        for name, _, acc, cl in c.methods:
            if acc & 0x0040 or name.startswith("access$"):     # bridge methods repeat a call that the source has once
                continue
            src = name.split("$")[1] if name.startswith("lambda$") and name.count("$") >= 2 else name
            src = {"<init>": outer.rsplit("::", 1)[-1], "<clinit>": "<static>", "new": outer.rsplit("::", 1)[-1],
                   "static": "<static>"}.get(src, src)
            for op, cn, m, desc, line in cl:
                d = resolve(cn, m)
                rec = {"caller": f"src:{f}::{outer}::{src}", "cls": cn, "method": m, "file": f, "line": line, "dyn": False,
                       "argc": n_args(desc), "iface": "", "static": op == 184, "targets": []}
                if d in cs:
                    impl = {d} if m in concrete[d] else {x for x in below(d) if m in concrete[x]}
                    if cs[d].interface or m not in concrete[d]:
                        rec.update(dyn=True, iface=short(d))
                        impl |= {x for x in below(d) if m in concrete[x]}
                    rec["targets"] = [(where[x], qual(x), short(x).split("$")[-1] if m == "<init>" else m) for x in impl if where[x]]
                yield rec
