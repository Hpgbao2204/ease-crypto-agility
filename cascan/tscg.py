"""Approximate call-graph front-end for Rust, Java, C#, and C++ built on tree-sitter.

The output matches the Go front-end (frontends/gocg): one JSON edge per call made inside a client function, plus a
function table with signatures. Resolution is name based:

* Internal functions are identified as ``src:<file>::<container>::<name>``.
* A qualified callee (``k256::ecdsa::SigningKey::sign``, ``org.bouncycastle.X.y``, ``CKey::Sign``) is resolved through the
  file's imports (Rust ``use`` aliases, Java imports, C# usings, C++ includes) and emitted as ``ext:<path>``.
* A method call ``x.m()`` is resolved through the static type of ``x``: parameters, typed locals, constructor
  initializers, and fields of the enclosing type. A receiver typed by an interface, trait, trait object, or generic
  parameter yields dispatch edges (``dyn`` with ``iface`` set) to the implementations in the client.
* When the receiver type stays unknown, internal candidates are marked ``guess``; they support role reachability only.
  Library candidates are marked ``guess`` too, and the inventory decides whether the evidence is unambiguous.

The precision and recall of this approximation are measured against the calls that the compilers record (RQ1, oracle.py).
"""
from __future__ import annotations

import json
import os
import re
from functools import lru_cache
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
                   call={"invocation_expression"}, new={"object_creation_expression", "implicit_object_creation_expression"}),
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
        if node.type == "implicit_object_creation_expression":       # T x = new(...): the declaration names the type
            p = node.parent
            while p is not None and p.type in ("equals_value_clause", "variable_declarator", "arrow_expression_clause"):
                p = p.parent
            ty = _t(p.child_by_field_name("type")) if p is not None and p.type in ("variable_declaration", "property_declaration") else ""
            return norm_type(ty), "<init>" if ty else ""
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
        return q if head != "Self" else None
    if head in imp:
        return imp[head] + (sep + rest if rest else "")
    if lang == "rust" and head and head[0].islower() and head not in ("std", "core", "alloc"):
        return q  # an external crate path written in full
    if lang in ("java", "csharp", "cpp"):
        return q  # matched against catalog patterns that accept bare class names or namespaces
    return None


# ---------------------------------------------------------------- receiver types
SMART = {"Arc", "Box", "Rc", "Cow", "Ref", "RefMut", "Pin", "Lazy", "unique_ptr", "shared_ptr", "optional", "Optional",
         "Option", "Supplier", "Span", "const", "mut", "final", "readonly", "struct", "class", "std"}
ABSTRACT_MARK = "~"  # prefix of a type known only through an interface, trait object, or generic bound


def norm_type(t: str, generics: dict | None = None) -> str:
    """Head type name of a written type; smart pointers are unwrapped and `dyn`/`impl`/generic types are marked."""
    t = re.sub(r"'\w+|[&*\[\]?]", " ", t).strip()
    t = re.sub(r"^(?:const|mut|final|readonly|ref|in|out|static|constexpr|mutable|inline)\s+", "", t.strip())
    t = re.sub(r"^(?:const|mut|final|readonly|ref|in|out|static|constexpr|mutable|inline)\s+", "", t.strip())
    m = re.match(r"^\(?\s*(dyn|impl)\s+([\w:]+)", t)
    if m:
        return ABSTRACT_MARK + m.group(2)
    m = re.match(r"^([\w:.]+)\s*(?:<(.*)>)?", t, re.S)
    if not m:
        return ""
    head = m.group(1)
    last = re.split(r"::|\.", head)[-1]
    if last in SMART and m.group(2):
        return norm_type(m.group(2), generics)
    if generics and head in generics:
        return ABSTRACT_MARK + generics[head] if generics[head] else ""
    return head


def _generics(sig: str, lang: str) -> dict:
    """Generic parameter -> first bound, from '<T: Bound>', 'where T: Bound' (Rust) or '<T extends Bound>' (Java)."""
    if lang == "rust":
        return {m.group(1): m.group(2) for m in re.finditer(r"\b([A-Z]\w*)\s*:\s*(?:\?Sized\s*\+\s*)?([A-Z][\w:]*)", sig)}
    if lang == "java":
        return {m.group(1): m.group(2) for m in re.finditer(r"\b([A-Z]\w*)\s+extends\s+([A-Z][\w.]*)", sig)}
    if lang == "csharp":
        return {m.group(1): m.group(2) for m in re.finditer(r"where\s+([A-Z]\w*)\s*:\s*(?:struct,\s*|class,\s*)?([A-Z][\w.]*)", sig)}
    return {}


CTOR = re.compile(r"^(new\w*|default|from\w*|try_from\w*|with_\w+|generate\w*|random\w*|init|create|getInstance|build|"
                  r"deserialize|parse|empty|infinity)$", re.I)


def _value_type(v, lang) -> str:
    """Type of an initializer expression when it is syntactically evident."""
    while v is not None and v.type in ("try_expression", "await_expression", "reference_expression",
                                       "parenthesized_expression"):
        kids = v.named_children
        v = kids[0] if kids else None
    if v is None:
        return ""
    if v.type in ("object_creation_expression", "struct_expression", "compound_literal_expression"):
        return _t(v.child_by_field_name("type") or v.child_by_field_name("name"))
    if v.type == "call_expression":
        f = v.child_by_field_name("function")
        if f is not None and f.type == "field_expression" and _t(f.child_by_field_name("field")) in (
                "unwrap", "expect", "clone", "unwrap_or_default", "map_err", "chain_update", "to_owned"):
            return _value_type(f.child_by_field_name("value"), lang)
        s = re.sub(r"<[^<>]*>", "", _t(f))
        if "::" in s:
            q, _, name = s.rpartition("::")
            q = q.rstrip(":")
            if CTOR.match(name) and q.rsplit("::", 1)[-1][:1].isupper():
                return q
        elif lang == "cpp" and re.match(r"^C?[A-Z]\w+$", s):
            return s  # T(...) temporary
    if v.type in ("method_invocation", "invocation_expression"):
        s = _t(v).split("(", 1)[0]
        if "." in s:
            q, _, name = s.rpartition(".")
            if CTOR.match(name) and q.rsplit(".", 1)[-1][:1].isupper():
                return q
    return ""


def _ident(n) -> str:
    """Declared identifier inside a pattern or declarator."""
    while n is not None and n.type not in ("identifier", "field_identifier"):
        nxt = n.child_by_field_name("declarator") or n.child_by_field_name("pattern")
        if nxt is None:
            nxt = next((c for c in n.named_children if c.type in (
                "identifier", "field_identifier", "mut_pattern", "reference_declarator", "pointer_declarator")), None)
        n = nxt
    return _t(n) if n is not None else ""


DECL = {
    "rust": {"parameter", "let_declaration", "field_declaration", "closure_parameter"},
    "java": {"formal_parameter", "local_variable_declaration", "field_declaration", "resource",
             "enhanced_for_statement"},
    "csharp": {"parameter", "variable_declaration", "property_declaration"},
    "cpp": {"parameter_declaration", "declaration", "field_declaration", "optional_parameter_declaration"},
}


def declared(n, lang) -> list[tuple[str, str]]:
    """(name, written type) pairs introduced by a declaration node."""
    ty = _t(n.child_by_field_name("type"))
    out = []
    if lang == "rust":
        if n.type == "field_declaration":
            return [(_t(n.child_by_field_name("name")), ty)]
        name = _ident(n.child_by_field_name("pattern"))
        return [(name, ty or _value_type(n.child_by_field_name("value"), lang))] if name else []
    if lang in ("java", "csharp"):
        nm = n.child_by_field_name("name")
        if nm is not None:
            return [(_t(nm), ty or _value_type(n.child_by_field_name("value"), lang))]
        for d in n.named_children:
            if d.type == "variable_declarator":
                name = _t(d.child_by_field_name("name")) or _ident(d)
                val = d.child_by_field_name("value") or (d.named_children[-1] if len(d.named_children) > 1 else None)
                out.append((name, _value_type(val, lang) if ty in ("var", "") else ty))
        return out
    for d in n.children_by_field_name("declarator"):
        name = _ident(d)
        if name and ty:
            val = d.child_by_field_name("value")
            out.append((name, _value_type(val, lang) if ty == "auto" else ty))
    return out


def receiver(node, lang):
    """Receiver expression of a method call whose receiver is not a type name."""
    if lang == "java":
        return node.child_by_field_name("object")
    f = node.child_by_field_name("function")
    if f is None:
        return None
    return f.child_by_field_name("value" if lang == "rust" else "expression" if lang == "csharp" else "argument")


def receiver_type(r, lang, scope: dict, owner: str) -> tuple[str, str]:
    """('type', T) when the scope types the receiver, ('field', name) for a field of the enclosing type, else ('', '')."""
    while r is not None and r.type in ("parenthesized_expression", "reference_expression", "await_expression",
                                       "try_expression", "pointer_expression", "unary_expression"):
        r = r.named_children[0] if r.named_children else None
    while lang == "cpp" and r is not None and r.type in ("binary_expression", "parenthesized_expression"):
        r = r.child_by_field_name("left") or r.named_children[0]      # (HashWriter{} << a << b).GetHash()
    if r is None:
        return "", ""
    s = _t(r)
    if s in ("self", "this"):
        return ("type", owner) if owner else ("", "")
    if re.match(r"^\w+$", s):
        if scope.get(s, "").startswith("@"):      # bound by an enum pattern: the type is a field of the variant
            return "fieldof", scope[s][1:]
        return ("type", scope[s]) if s in scope else ("field", s)
    m = re.match(r"^(?:self|this)(?:\.|->)(\w+)$", s)
    if m:
        return "field", m.group(1)
    m = re.match(r"^(\w+)(?:\.|->)(\w+)$", s)
    if m and m.group(1) in scope:
        return "fieldof", scope[m.group(1)] + "|" + m.group(2)
    v = _value_type(r, lang)
    if v:
        return "type", norm_type(v)
    # fluent chains: hasher.update(a).finalize(), CHash256().Write(x).Finalize(y)
    if r.type in ("call_expression", "method_invocation", "invocation_expression"):
        inner = receiver(r, lang)
        name = callee_text(r, lang)[1]
        if inner is not None and name in ("update", "Write", "write", "chain", "chain_update", "clone", "Update", "as_ref") or (
                lang == "java" and name in ("get", "orElseThrow")):
            got = receiver_type(inner, lang, scope, owner)
            if got[1]:
                return got
        if name:                                  # a.b().c(): the return type of the client method b
            return "ret", name
    return "", ""


# ---------------------------------------------------------------- per file
TEST_ATTR = re.compile(r"cfg\(\s*(?:test|any\([^)]*\btest\b|feature\s*=\s*\"[^\"]*(?:test|bench|fuzz)[^\"]*\")|\btest\]|::test\b")


def _is_test(n) -> bool:
    """Items compiled for tests only: #[cfg(test)] modules, impls, and functions, and #[test] functions."""
    if n.type not in ("mod_item", "function_item", "impl_item"):
        return False
    if n.type == "mod_item" and _t(n.child_by_field_name("name")) in ("tests", "test", "benches", "test_utils", "mock"):
        return True
    p = n.prev_sibling
    while p is not None and p.type in ("attribute_item", "line_comment", "block_comment"):
        if p.type == "attribute_item" and TEST_ATTR.search(_t(p)):
            return True
        p = p.prev_sibling
    return False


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


def _returns(sig: str, name: str, lang: str, gens: dict) -> str:
    """Head type that a function returns, '' when it is void or generic."""
    if lang == "rust":
        m = re.search(r"->\s*(.+?)(?:\s+where\b.*)?$", sig)
        t = re.sub(r"^Result\s*<\s*", "", m.group(1)) if m else ""
    else:
        m = re.match(rf"(?:@\w+(?:\([^)]*\))?\s*)*((?:[\w.:<>,\[\]?&*]|\s)+?)\s*\b{re.escape(name)}\s*[(<]", sig)
        t = re.sub(r"\b(public|private|protected|internal|static|final|override|virtual|abstract|sealed|async|default|synchronized|inline|"
                   r"explicit|constexpr|const|readonly|partial|new|unsafe|extern)\b", " ", re.sub(r"^\s*<[^>]*>", "", m.group(1))) if m else ""
        t = re.sub(r"^\s*<[^>]*>", "", t)
    t = norm_type(t, gens)
    return "" if t in ("void", "Self", "T") else t


INTERFACE = {"rust": {"trait_item"}, "java": {"interface_declaration"}, "csharp": {"interface_declaration"}, "cpp": set()}


def _own_type(conts: list) -> str:
    """Type name of the innermost container: '<Tr for T>' -> 'T'."""
    c = next((x for x in reversed(conts) if x), "")
    return re.sub(r"^<.* for ", "", c).rstrip(">").split("::")[-1]


def _variant_fields(n, gens) -> dict:
    """Types of the payload of each variant of a Rust enum: {'Enum#Variant': {field or index: type}}."""
    enum, out = _t(n.child_by_field_name("name")), {}
    body = n.child_by_field_name("body")
    for v in body.named_children if body is not None else []:
        if v.type != "enum_variant":
            continue
        fs = {}
        for part in v.named_children:
            if part.type == "field_declaration_list":
                for f in part.named_children:
                    if f.type == "field_declaration":
                        fs[_t(f.child_by_field_name("name"))] = norm_type(_t(f.child_by_field_name("type")), gens)
            elif part.type == "ordered_field_declaration_list":
                types = [c for c in part.named_children if c.type not in ("attribute_item", "line_comment", "visibility_modifier")]
                fs.update({str(i): norm_type(_t(c), gens) for i, c in enumerate(types)})
        out[f"{enum}#{_t(v.child_by_field_name('name'))}"] = fs
    return out


def _pattern_bindings(n, owner: str) -> dict:
    """Variables bound by `Enum::Variant { a, b: c }` or `Enum::Variant(a)`, as '@Enum#Variant|field'."""
    path = re.sub(r"<.*?>", "", _t(n.child_by_field_name("type"))).split("::")
    if len(path) < 2:
        return {}
    key = f"@{owner if path[-2] == 'Self' else path[-2]}#{path[-1]}|"
    out = {}
    if n.type == "struct_pattern":
        for f in n.named_children:
            if f.type == "field_pattern":
                name = _t(f.child_by_field_name("name"))
                var = _t(f.child_by_field_name("pattern")) or name
                out[re.sub(r"^(ref |mut )+", "", var)] = key + re.sub(r"^(ref |mut )+", "", name)
    else:
        for i, c in enumerate(n.named_children[1:]):
            out[re.sub(r"^(ref |mut )+", "", _t(c))] = key + str(i)
    return {k: v for k, v in out.items() if re.fullmatch(r"\w+", k) and k != "_"}


def parse_file(args):
    path, rel = args
    empty = ([], [], {}, {}, set(), "")
    try:
        src = Path(path).read_bytes()
    except OSError:
        return empty
    if len(src) > 4_000_000:
        return empty
    root = _parser.parse(src).root_node
    lang = _lang
    imp = imports(root, lang)
    spec = SPEC[lang]
    fns, calls = [], []
    fields: dict = {}      # type -> {field: type}
    interfaces: set = set()
    static_fns: set = set()
    pkg = ""
    for n in root.children:
        if n.type == "package_declaration":
            pkg = _t(n).replace("package", "", 1).strip(" ;")

    def visit(n, conts, fid, scope, gens, off=0):
        t = n.type
        if t == "macro_invocation" and fid is None and _t(n.child_by_field_name("macro")).endswith("lazy_static"):
            tt = next((c for c in n.children if c.type == "token_tree"), None)
            if tt is not None:      # same length, so that positions stay valid
                body = re.sub(rb"\bstatic ref\b", b"static    ", tt.text[1:-1])
                for c in _parser.parse(body).root_node.children:
                    visit(c, conts, None, scope, gens, off + tt.start_point[0])
            return
        if t == "macro_invocation" and fid is not None:
            # arguments of expression macros (assert!, vec!, format!, ensure!, ...) are re-parsed as call arguments
            tt = next((c for c in n.children if c.type == "token_tree"), None)
            if tt is not None and b"(" in tt.text[1:-1] and len(tt.text) < 20000:
                sub = _parser.parse(b"fn m() { x(" + tt.text[1:-1] + b"); }").root_node
                body = sub.children[0].child_by_field_name("body") if sub.children else None
                if body is not None:
                    for c in body.children:
                        visit(c, conts, fid, scope, gens, off + tt.start_point[0])
            return
        if lang == "rust" and _is_test(n):
            return
        if t in INTERFACE[lang]:
            interfaces.add(_container_name(n, lang))
        if t in spec["cont"]:
            conts = conts + [_container_name(n, lang)]
            body = n.child_by_field_name("body")
            head = n.text[: (body.start_byte if body is not None else n.end_byte) - n.start_byte].decode("utf-8", "replace")
            gens = {**gens, **_generics(head, lang)}
        elif t == "struct_item":
            conts = conts + [_t(n.child_by_field_name("name"))]
            gens = {**gens, **_generics(_t(n), lang)}
        if t in spec["fn"]:
            name = _fn_name(n, lang)
            fid = "src:" + rel + "::" + "::".join([c for c in conts if c] + [name])
            sig, pub = _sig(n, lang)
            gens = {**gens, **_generics(sig, lang)}
            scope = {}
            sig_paths = sorted({imp[w] for w in re.findall(r"[A-Za-z_]\w*", sig) if w in imp})
            fns.append({"fn": fid, "file": rel, "line": n.start_point[0] + 1, "end": n.end_point[0] + 1,
                        "sig": sig, "sig_paths": sig_paths, "exported": pub, "name": name, "ret": _returns(sig, name, lang, gens),
                        "gen": sorted({b for b in gens.values() if b}),
                        "pkg": rel.rsplit("/", 1)[0] if "/" in rel else "."})
        if t == "enum_item":
            fields.update(_variant_fields(n, gens))
        elif t in ("struct_pattern", "tuple_struct_pattern") and fid is not None:
            scope.update(_pattern_bindings(n, _own_type(conts)))
        if t in DECL[lang]:
            for name, ty in declared(n, lang):
                ty = norm_type(ty, gens)
                if not name or not ty:
                    continue
                if fid is None:
                    fields.setdefault(_own_type(conts), {})[name] = ty
                else:
                    scope[name] = ty
        if fid is None and lang != "go" and (t in spec["call"] or t in spec["new"]):
            # static initialisers and constants belong to a synthetic function of their type
            fid = "src:" + rel + "::" + "::".join([c for c in conts if c] + ["<static>"])
            scope = {}
            if fid not in static_fns:
                static_fns.add(fid)
                fns.append({"fn": fid, "file": rel, "line": n.start_point[0] + 1, "end": n.end_point[0] + 1, "sig": "",
                            "sig_paths": [], "exported": False, "name": "<static>", "gen": [],
                            "pkg": rel.rsplit("/", 1)[0] if "/" in rel else "."})
        # the receiver scope must see the declaration before the calls that follow it: children are visited in order
        if fid is not None and (t in spec["call"] or t in spec["new"]):
            q, name = callee_text(n, lang)
            if name:
                kind = ty = recv = ""
                al = n.child_by_field_name("arguments")
                argc = al.named_child_count if al is not None else 0
                owner = _own_type(conts)
                if lang == "cpp" and "::" in _fn_tail(fid):
                    owner = _fn_tail(fid).rsplit("::", 1)[0].split("::")[-1]
                if q is None:
                    r = receiver(n, lang)
                    recv = _t(r)[-60:]
                    kind, ty = receiver_type(r, lang, scope, owner)
                elif q == "Self":
                    q = owner
                calls.append((fid, q, name, _name_line(n, lang) + off, kind, ty, owner, recv, argc))
        for c in n.children:
            visit(c, conts, fid, scope, gens, off)

    visit(root, [], None, {}, {})
    return fns, calls, imp, fields, interfaces, pkg


def _name_line(n, lang) -> int:
    """Line of the callee name, so that each link of a multi-line call chain has its own position."""
    if lang == "java":
        nm = n.child_by_field_name("name")
    else:
        f = n.child_by_field_name("function")
        nm = f
        if f is not None and f.type in ("field_expression", "member_access_expression"):
            nm = f.child_by_field_name("field") or f.child_by_field_name("name")
    return (nm or n).start_point[0] + 1


def _fn_tail(fid: str) -> str:
    return fid[4:].partition("::")[2]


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


def _crates(root: Path) -> dict[str, str]:
    """Rust crates that the client itself defines: name -> directory."""
    out = {}
    for dp, dns, files in os.walk(root):
        dns[:] = [d for d in dns if not d.startswith(".") and d != "target"]
        if "Cargo.toml" in files:
            m = re.search(r"\[package\][^\[]*?^\s*name\s*=\s*\"([^\"]+)\"",
                          (Path(dp) / "Cargo.toml").read_text(encoding="utf-8", errors="replace"), re.S | re.M)
            if m:
                out[m.group(1).replace("-", "_")] = Path(dp).relative_to(root).as_posix()
    return out


def _types_of(fid: str) -> tuple[str, str]:
    """(implementing type, trait) of a function id."""
    tail = _fn_tail(fid)
    cont = tail.rsplit("::", 1)[0] if "::" in tail else ""
    m = re.match(r"^(?:.*::)?<(.+) for (.+)>$", cont)
    if m:
        return m.group(2).split("::")[-1], m.group(1).split("::")[-1]
    return cont.split("::")[-1], ""


HEADER = re.compile(r"\b(?:class|interface|struct|record|enum)\s+([A-Z]\w*)((?:[^{};]|\{(?!\s))*)")

def build(root: Path, lang: str, files: list[Path], out_edges: Path, out_fns: Path, jobs: int | None = None):
    jobs = jobs or max(1, (os.cpu_count() or 2) - 1)
    rels = [(str(f), f.relative_to(root).as_posix()) for f in files]
    fns, calls, imps, fields, ifaces, pkgs, pkg_of = [], [], {}, defaultdict(dict), set(), set(), {}
    with ProcessPoolExecutor(jobs, initializer=_init, initargs=(lang,)) as ex:
        for (_, rel), (f, c, i, fl, itf, pkg) in zip(rels, ex.map(parse_file, rels, chunksize=32)):
            fns += f
            calls += c
            imps[rel] = i
            ifaces |= itf
            if pkg:
                pkgs.add(pkg)
                pkg_of[rel] = pkg + "."
            for ty, m in fl.items():
                fields[ty].update(m)
    by_name, by_type = defaultdict(list), defaultdict(list)
    types = set()
    for f in fns:
        ty, tr = _types_of(f["fn"])
        by_name[f["name"].split("::")[-1]].append(f["fn"])
        by_type[(ty, f["name"].split("::")[-1])].append(f["fn"])
        types.add(ty)
        if tr:
            by_type[(tr, f["name"])].append(f["fn"])
        ext = re.search(r"\(\s*this\s+(?:in\s+|ref\s+)?([\w.]+)", f["sig"]) if lang == "csharp" else None
        if ext:                         # extension method: callable on the type of its first parameter
            by_type[(ext.group(1).split(".")[-1], f["name"])].append(f["fn"])
    types.discard("")
    returned = defaultdict(set)        # method name -> types that the client's methods of this name return
    for f in fns:
        returned[f["name"].split("::")[-1]].add(f.get("ret", ""))
    crates = _crates(root) if lang == "rust" else {}
    crate_at = {d: n for n, d in crates.items()}

    def crate_path(fid: str) -> str:
        """Path of a client function of a Rust crate, as another crate writes it: crate::module::Type::name."""
        f, _, tail = fid[4:].partition("::")
        name = crate_at.get(_crate(f))
        if name is None:
            return ""
        mods = [x for x in f[len(crates[name]):].removesuffix(".rs").split("/") if x not in ("", "src", "lib", "main", "mod")]
        ty = _types_of(fid)[0]
        return "::".join([name, *mods, *([ty] if ty else []), tail.rsplit("::", 1)[-1]])
    sep = "::" if lang in ("rust", "cpp") else "."

    def owned(path: str) -> bool:
        """The referenced module or type is defined by the client."""
        if lang == "rust":
            return path.split("::", 1)[0] in (*crates, "crate", "self", "super")
        return path in pkgs or path.rsplit(".", 1)[0] in pkgs or re.split(r"::|\.", path)[-1] in types

    generic = {"crate", "self", "super", "src", "types", "traits", "crypto", "core", "lib", "mod", "prelude", "com", "org",
               "net", "main", "java"}

    def narrow(cands: list, path: str) -> list:
        """Among same-named types, prefer those whose file path carries a distinctive segment of the written path."""
        segs = [x.lower() for x in re.split(r"::|\.", path)[:-1] if x.lower() not in generic]
        for seg in reversed(segs):
            hit = [c for c in cands if seg.replace("-", "_") in c[4:].split("::", 1)[0].lower().replace("-", "_")]
            if hit:
                return hit
        return cands

    direct_sub = defaultdict(set)      # type -> types that extend or implement it (Java, C#)
    if lang in ("java", "csharp"):
        for f in files:
            for m in HEADER.finditer(Path(f).read_text(encoding="utf-8", errors="replace")):
                for sup in re.findall(r"\b[A-Z]\w*", re.sub(r"<[^<>]*>", "", re.sub(r"<[^<>]*>", "", m.group(2)))):
                    if sup != m.group(1):
                        direct_sub[sup].add(m.group(1))

    @lru_cache(maxsize=None)
    def subtypes(t: str) -> frozenset:
        seen, stack = set(), [t]
        while stack:
            for x in direct_sub.get(stack.pop(), ()):
                if x not in seen:
                    seen.add(x)
                    stack.append(x)
        return frozenset(seen)

    n_edges = n_typed = n_recv = 0
    with open(out_edges, "w", encoding="utf-8") as eo:
        for fid, q, name, line, kind, ty, owner, recv, argc in calls:
            rel = fid[4:].split("::", 1)[0]
            imp = imps.get(rel, {})
            out = []       # (callee, dyn, iface, guess, owned)
            if q is None:
                n_recv += 1
                if kind == "field":
                    ty = fields.get(owner, {}).get(ty, "")
                elif kind == "fieldof":
                    t0, fld = ty.split("|", 1)
                    ty = fields.get(re.split(r"::|\.", t0.lstrip(ABSTRACT_MARK))[-1], {}).get(fld, "")
                elif kind == "ret":
                    one = {re.split(r"::|\.", x.lstrip(ABSTRACT_MARK))[-1]: x for x in returned.get(ty, {""})}
                    ty = next(iter(one.values())) if len(one) == 1 else ""      # unambiguous over the whole client
                if ty:
                    n_typed += 1
                    abstract = ty.startswith(ABSTRACT_MARK)
                    ty = ty.lstrip(ABSTRACT_MARK)
                    last = re.split(r"::|\.", ty)[-1]
                    abstract = abstract or last in ifaces
                    path = resolve_qualifier(ty, lang, imp) or ty
                    out.append((f"(ext:{path}).{name}", abstract, last if abstract else "", False, owned(path)))
                    out += [(c, abstract, last if abstract else "", False, True) for c in narrow(by_type.get((last, name), []), path)[:40]]
                    if lang == "rust":          # a type of a client crate that K names
                        out += [(f"(ext:{p.rpartition('::')[0]}).{name}", abstract, "", False, True)
                                for p in {crate_path(c) for c in by_type.get((last, name), [])[:40]} if p]
                    if abstract and lang in ("java", "csharp"):      # class-hierarchy dispatch to the implementors
                        for sub in sorted(subtypes(last)):
                            out += [(c, True, last, False, True) for c in by_type.get((sub, name), [])[:40]]
                if not ty or (lang == "rust" and not by_type.get((last, name))):
                    for path in set(imp.values()):
                        last = re.split(r"::|\.", path)[-1]
                        if lang in ("rust", "java") and last[:1].isupper():
                            out.append((f"(ext:{path}).{name}", False, "", True, owned(path)))
                    cands = [c for c in by_name.get(name, []) if _visible(c, rel, imp)]
                    if 0 < len(cands) <= CAP:
                        out += [(c, False, "", True, True) for c in cands]
            else:
                ext = resolve_qualifier(q, lang, imp) if q else imp.get(name)
                last = re.split(r"::|\.", q)[-1] if q else ""
                if ext is not None:
                    out.append(("ext:" + (ext if not q else ext + sep + name), False, "", False, owned(ext)))
                if last and last[:1].isupper():
                    cands = narrow(by_type.get((last, name), []), ext or q)[:40]
                elif last:   # module path: the file or directory carries the module name
                    cands = [c for c in by_name.get(name, []) if re.search(rf"[/:]{re.escape(last)}[/.:]", c)]
                else:        # unqualified: same file first, then same crate/package, then a unique definition
                    def callable_bare(c):
                        ty = _types_of(c)[0]
                        return ty == owner if lang in ("java", "csharp") else (not ty[:1].isupper() or (lang == "cpp" and ty == owner))
                    allc = [c for c in by_name.get(name, []) if callable_bare(c)]
                    cands = ([c for c in allc if c[4:].split("::", 1)[0] == rel]
                             or [c for c in allc if _crate(c[4:].split("::", 1)[0]) == _crate(rel)]
                             or (allc if len(allc) == 1 else []))
                    if lang in ("java", "csharp") and cands and owner:          # own method of a class that K names
                        out.append((f"(ext:{pkg_of.get(rel, '')}{owner}).{name}", False, "", False, True))
                if 0 < len(cands) <= CAP:
                    out += [(c, False, "", False, True) for c in cands]
                    if lang == "rust":          # a client crate that K names, called from inside the crate
                        out += [("ext:" + p, False, "", False, True) for p in {crate_path(c) for c in cands} if p]
            for callee, dyn, iface, guess, own in out:
                rec = {"caller": fid, "callee": callee, "file": rel, "line": line, "dyn": bool(dyn), "argc": argc}
                if iface:
                    rec["iface"] = iface
                if guess:
                    rec["guess"] = True
                    rec["recv"] = recv
                if own:
                    rec["owned"] = True
                eo.write(json.dumps(rec) + "\n")
                n_edges += 1
    with open(out_fns, "w", encoding="utf-8") as fo:
        for f in fns:
            fo.write(json.dumps(f) + "\n")
    return len(fns), len(calls), n_edges, n_typed / max(1, n_recv)


if __name__ == "__main__":
    # python -m cascan.tscg <lang> <root> <edges.jsonl> <fns.jsonl> < list-of-files
    lang, root, eo, fo = sys.argv[1:5]
    files = [Path(l.strip()) for l in sys.stdin if l.strip()]
    print(build(Path(root), lang, files, Path(eo), Path(fo)))
