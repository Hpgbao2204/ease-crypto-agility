"""Approximate call-graph front-end for Rust, Java, C#, and C++ built on tree-sitter.

The output matches the Go front-end (frontends/gocg): one JSON edge per call made inside a client function, plus a
function table with signatures. Resolution is name based:

* Internal functions are identified as ``src:<file>::<container>::<name>``.
* A qualified callee (``k256::ecdsa::SigningKey::sign``, ``org.bouncycastle.X.y``, ``CKey::Sign``) is resolved through the
  file's imports (Rust ``use`` aliases, Java imports, C# usings, C++ includes) and emitted as ``ext:<path>``.
* A method call on a receiver of unknown type (``key.sign(m)``) yields one candidate ``(ext:<import>).<method>`` per
  import of the file, and internal candidates by method name. Such edges are marked dynamic.

The precision of this approximation is measured against the precise Go front-end and against manual labels (RQ1).
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import tree_sitter as ts

LANG_MOD = {"rust": "tree_sitter_rust", "java": "tree_sitter_java", "csharp": "tree_sitter_c_sharp",
            "cpp": "tree_sitter_cpp"}

SPEC = {
    "rust": dict(fn={"function_item"}, cont={"impl_item", "trait_item", "mod_item"},
                 call={"call_expression"}, new=set()),
    "java": dict(fn={"method_declaration", "constructor_declaration"},
                 cont={"class_declaration", "interface_declaration", "enum_declaration", "record_declaration"},
                 call={"method_invocation"}, new={"object_creation_expression"}),
    "csharp": dict(fn={"method_declaration", "constructor_declaration", "local_function_statement"},
                   cont={"class_declaration", "struct_declaration", "interface_declaration", "record_declaration"},
                   call={"invocation_expression"}, new={"object_creation_expression"}),
    "cpp": dict(fn={"function_definition"}, cont={"class_specifier", "struct_specifier", "namespace_definition"},
                call={"call_expression"}, new=set()),
}
CAP = 8  # max internal candidates for an unqualified method name before the call is treated as unresolvable

_parser = None
_lang = None


def _init(lang):
    global _parser, _lang
    mod = __import__(LANG_MOD[lang])
    _lang = lang
    _parser = ts.Parser(ts.Language(mod.language()))


def _t(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


# ---------------------------------------------------------------- imports
def _rust_uses(node, prefix, out):
    t = node.type
    if t in ("scoped_identifier", "identifier", "crate", "self", "super"):
        path = (prefix + "::" if prefix else "") + _t(node)
        out[path.rsplit("::", 1)[-1]] = path
    elif t == "use_as_clause":
        path = (prefix + "::" if prefix else "") + _t(node.child_by_field_name("path"))
        out[_t(node.child_by_field_name("alias"))] = path
    elif t == "scoped_use_list":
        p = node.child_by_field_name("path")
        np = (prefix + "::" if prefix else "") + _t(p) if p is not None else prefix
        _rust_uses(node.child_by_field_name("list"), np, out)
    elif t == "use_list":
        for c in node.named_children:
            _rust_uses(c, prefix, out)
    elif t == "use_wildcard":
        out["*" + _t(node)] = (prefix + "::" if prefix else "") + _t(node).rstrip("*").rstrip(":")


def imports(root, lang) -> dict[str, str]:
    """Local name -> imported path. Keys starting with '*' are wildcard/namespace imports."""
    out: dict[str, str] = {}
    for n in root.children:
        if lang == "rust" and n.type == "use_declaration":
            arg = n.child_by_field_name("argument")
            if arg is not None:
                _rust_uses(arg, "", out)
        elif lang == "java" and n.type == "import_declaration":
            s = _t(n).replace("import", "", 1).replace("static", "").strip(" ;")
            out[("*" + s) if s.endswith("*") else s.rsplit(".", 1)[-1]] = s.rstrip(".*")
        elif lang == "csharp" and n.type == "using_directive":
            s = _t(n).replace("global", "").replace("using", "", 1).replace("static", "").strip(" ;")
            if "=" in s:
                a, b = (x.strip() for x in s.split("=", 1))
                out[a] = b
            else:
                out["*" + s] = s
        elif lang == "cpp" and n.type == "preproc_include":
            p = _t(n.child_by_field_name("path")).strip('<>"')
            out["*" + p] = p
    if lang == "csharp":  # usings may sit inside a namespace block
        for n in root.children:
            if n.type in ("namespace_declaration", "file_scoped_namespace_declaration"):
                body = n.child_by_field_name("body") or n
                for c in body.children:
                    if c.type == "using_directive":
                        s = _t(c).replace("using", "", 1).strip(" ;")
                        out["*" + s] = s
    return out


# ---------------------------------------------------------------- callee text
def callee_text(node, lang) -> tuple[str, str | None]:
    """Return (qualifier path or '', name) for a call node; qualifier is None for receiver calls of unknown type."""
    if lang == "rust":
        f = node.child_by_field_name("function")
        if f is None:
            return "", ""
        if f.type == "field_expression":
            return None, _t(f.child_by_field_name("field"))
        if f.type == "generic_function":
            f = f.child_by_field_name("function")
        s = re.sub(r"<[^<>]*>", "", _t(f))
        if "::" in s:
            q, _, name = s.rpartition("::")
            return q, name
        return "", s
    if lang == "java":
        if node.type == "object_creation_expression":
            return _t(node.child_by_field_name("type")).split("<")[0], "<init>"
        obj = node.child_by_field_name("object")
        name = _t(node.child_by_field_name("name"))
        if obj is None or obj.type == "this":
            return "", name
        o = _t(obj)
        return (o, name) if obj.type in ("identifier", "field_access", "scoped_identifier") and o[:1].isupper() else (None, name)
    if lang == "csharp":
        if node.type == "object_creation_expression":
            return _t(node.child_by_field_name("type")).split("<")[0], "<init>"
        f = node.child_by_field_name("function")
        if f is None:
            return "", ""
        if f.type == "member_access_expression":
            o = f.child_by_field_name("expression")
            name = _t(f.child_by_field_name("name")).split("<")[0]
            s = _t(o)
            return (s, name) if s[:1].isupper() else (None, name)
        return "", _t(f).split("<")[0]
    # cpp
    f = node.child_by_field_name("function")
    if f is None:
        return "", ""
    if f.type == "field_expression":
        return None, _t(f.child_by_field_name("field"))
    s = re.sub(r"<[^<>]*>", "", _t(f))
    if "::" in s:
        q, _, name = s.rpartition("::")
        return q.lstrip(":"), name
    return "", s


def resolve_qualifier(q: str, lang: str, imp: dict) -> str | None:
    """Map a written qualifier to an imported path; None when it is internal or unknown."""
    sep = "::" if lang in ("rust", "cpp") else "."
    head, _, rest = q.partition(sep)
    if lang == "rust" and head in ("crate", "self", "super", "Self"):
        return None
    if head in imp:
        return imp[head] + (sep + rest if rest else "")
    if lang == "rust" and head and head[0].islower() and head not in ("std", "core", "alloc"):
        return q  # an external crate path written in full
    if lang in ("java", "csharp", "cpp"):
        return q  # matched against catalog patterns that accept bare class names or namespaces
    return None


# ---------------------------------------------------------------- per file
def _is_test_mod(n) -> bool:
    if n.type != "mod_item":
        return False
    name = _t(n.child_by_field_name("name"))
    prev = n.prev_sibling
    return name in ("tests", "test", "benches") or (prev is not None and prev.type == "attribute_item" and "test" in _t(prev))


def _fn_name(n, lang) -> str:
    nm = n.child_by_field_name("name")
    if nm is None and lang == "cpp":
        d = n.child_by_field_name("declarator")
        while d is not None and d.type not in ("identifier", "field_identifier", "qualified_identifier",
                                               "destructor_name", "operator_name"):
            d = d.child_by_field_name("declarator")
        nm = d
    return _t(nm) if nm is not None else "<anon>"


def _container_name(n, lang) -> str:
    if lang == "rust" and n.type == "impl_item":
        tr = n.child_by_field_name("trait")
        ty = _t(n.child_by_field_name("type")).split("<")[0]
        return f"<{_t(tr).split('<')[0]} for {ty}>" if tr is not None else ty
    nm = n.child_by_field_name("name")
    return _t(nm) if nm is not None else ""


def _sig(n, lang) -> tuple[str, bool]:
    body = n.child_by_field_name("body")
    end = body.start_byte if body is not None else n.end_byte
    sig = n.text[: end - n.start_byte].decode("utf-8", "replace")
    sig = " ".join(sig.split())
    if lang == "rust":
        pub = sig.startswith("pub")
    elif lang in ("java", "csharp"):
        pub = re.search(r"\b(public|protected)\b", sig) is not None
    else:
        pub = not re.search(r"\bstatic\b", sig)
    return sig[:400], pub


def parse_file(args):
    path, rel = args
    try:
        src = Path(path).read_bytes()
    except OSError:
        return [], [], {}
    tree = _parser.parse(src)
    root = tree.root_node
    lang = _lang
    imp = imports(root, lang)
    spec = SPEC[lang]
    fns, calls = [], []

    def visit(n, conts, fid):
        t = n.type
        if _is_test_mod(n):
            return
        if t in spec["cont"]:
            conts = conts + [_container_name(n, lang)]
        if t in spec["fn"]:
            name = _fn_name(n, lang)
            fid = "src:" + rel + "::" + "::".join([c for c in conts if c] + [name])
            sig, pub = _sig(n, lang)
            sig_paths = sorted({imp[w] for w in re.findall(r"[A-Za-z_]\w*", sig) if w in imp})
            fns.append({"fn": fid, "file": rel, "line": n.start_point[0] + 1, "end": n.end_point[0] + 1,
                        "sig": sig, "sig_paths": sig_paths, "exported": pub,
                        "name": name, "pkg": rel.rsplit("/", 1)[0] if "/" in rel else "."})
        if fid is not None and (t in spec["call"] or t in spec["new"]):
            q, name = callee_text(n, lang)
            if name:
                calls.append((fid, q, name, n.start_point[0] + 1))
        for c in n.children:
            visit(c, conts, fid)

    visit(root, [], None)
    return fns, calls, imp


def _crate(rel: str) -> str:
    parts = rel.split("/")
    for marker in ("src", "main", "include"):
        if marker in parts:
            return "/".join(parts[: parts.index(marker)])
    return "/".join(parts[:-1])


def _visible(cand: str, rel: str, imp: dict) -> bool:
    """An internal candidate of a receiver call is kept when its type is imported or it lives in the caller's crate."""
    cfile, _, rest = cand[4:].partition("::")
    container = rest.rsplit("::", 1)[0] if "::" in rest else ""
    ty = re.sub(r"^<.* for ", "", container).rstrip(">").split("::")[-1]
    return (ty and ty in imp) or _crate(cfile) == _crate(rel)


def build(root: Path, lang: str, files: list[Path], out_edges: Path, out_fns: Path, jobs: int | None = None):
    jobs = jobs or max(1, (os.cpu_count() or 2) - 1)
    rels = [(str(f), f.relative_to(root).as_posix()) for f in files]
    fns, calls, imps = [], [], {}
    with ProcessPoolExecutor(jobs, initializer=_init, initargs=(lang,)) as ex:
        for (_, rel), (f, c, i) in zip(rels, ex.map(parse_file, rels, chunksize=32)):
            fns += f
            calls += c
            imps[rel] = i
    by_name = defaultdict(list)
    for f in fns:
        by_name[f["name"]].append(f["fn"])
    sep = "::" if lang in ("rust", "cpp") else "."
    n_edges = 0
    with open(out_edges, "w", encoding="utf-8") as eo:
        for fid, q, name, line in calls:
            rel = fid[4:].split("::", 1)[0]
            imp = imps.get(rel, {})
            out = []
            if q is None:  # receiver of unknown type: guesses from imports, never counted as dispatch evidence
                for path in set(imp.values()):
                    last = re.split(r"::|\.", path)[-1]
                    if lang in ("rust", "java") and not last[:1].isupper():
                        continue  # only types can be receivers
                    out.append(("(ext:" + path + ")." + name, "guess"))
                cands = [c for c in by_name.get(name, []) if _visible(c, rel, imp)]
                if 0 < len(cands) <= CAP:
                    out += [(c, "guess") for c in cands]
            else:
                ext = resolve_qualifier(q, lang, imp) if q else (imp.get(name) if name in imp else None)
                if ext is not None:
                    out.append(("ext:" + (ext if not q else ext + sep + name), False))
                cands = [c for c in by_name.get(name, []) if not q or (q.split(sep)[-1] in c)]
                if 0 < len(cands) <= CAP:
                    dyn = len(cands) > 1
                    out += [(c, dyn) for c in cands]
            for callee, dyn in out:
                rec = {"caller": fid, "callee": callee, "file": rel, "line": line, "dyn": dyn is True}
                if dyn == "guess":
                    rec["guess"] = True
                eo.write(json.dumps(rec) + "\n")
                n_edges += 1
    with open(out_fns, "w", encoding="utf-8") as fo:
        for f in fns:
            fo.write(json.dumps(f) + "\n")
    return len(fns), len(calls), n_edges


if __name__ == "__main__":
    # python -m cascan.tscg <lang> <root> <edges.jsonl> <fns.jsonl> < list-of-files
    lang, root, eo, fo = sys.argv[1:5]
    files = [Path(l.strip()) for l in sys.stdin if l.strip()]
    print(build(Path(root), lang, files, Path(eo), Path(fo)))
