// ilcalls prints one JSON object per call instruction in the client assemblies below a build directory.
// Usage: ilcalls <build dir> <assembly name prefix> <source root>
// The line is that of the last sequence point before the call; `targets` are the client methods that may run.
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text.Encodings.Web;
using System.Text.Json;

var one = new OpCode[256]; var two = new OpCode[256];
foreach (var f in typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static))
{
    var o = (OpCode)f.GetValue(null);
    ushort v = (ushort)o.Value;
    if (v < 0x100) one[v] = o; else if (v >> 8 == 0xFE) two[v & 0xFF] = o;
}
string root = Path.GetFullPath(args[2]).Replace('\\', '/').TrimEnd('/') + "/";
var seen = new HashSet<string>();
var types = new Dictionary<string, TypeRec>();
var pending = new List<CallRec>();

string Doc(MetadataReader p, DocumentHandle h)
{
    if (h.IsNil) return "";
    string s = p.GetString(p.GetDocument(h).Name).Replace('\\', '/');
    return s.StartsWith(root, StringComparison.OrdinalIgnoreCase) ? s[root.Length..] : "";
}

foreach (string path in Directory.EnumerateFiles(args[0], args[1] + "*.dll", SearchOption.AllDirectories))
{
    string pdb = Path.ChangeExtension(path, ".pdb");
    if (!File.Exists(pdb) || path.Contains("Test") || !seen.Add(Path.GetFileName(path))) continue;
    using var pe = new PEReader(File.OpenRead(path));
    if (!pe.HasMetadata) continue;
    var md = pe.GetMetadataReader();
    using var pp = MetadataReaderProvider.FromPortablePdbStream(File.OpenRead(pdb));
    var sym = pp.GetMetadataReader();

    string DefName(TypeDefinitionHandle h)
    {
        var t = md.GetTypeDefinition(h);
        string n = Clean(md.GetString(t.Name));
        var d = t.GetDeclaringType();
        return d.IsNil ? Join(md.GetString(t.Namespace), n) : DefName(d) + "+" + n;
    }
    string RefName(TypeReferenceHandle h)
    {
        var t = md.GetTypeReference(h);
        string n = Clean(md.GetString(t.Name));
        return t.ResolutionScope.Kind == HandleKind.TypeReference ? RefName((TypeReferenceHandle)t.ResolutionScope) + "+" + n
                                                                 : Join(md.GetString(t.Namespace), n);
    }
    string TypeName(EntityHandle h)
    {
        if (h.IsNil) return "";
        if (h.Kind == HandleKind.TypeDefinition) return DefName((TypeDefinitionHandle)h);
        if (h.Kind == HandleKind.TypeReference) return RefName((TypeReferenceHandle)h);
        if (h.Kind != HandleKind.TypeSpecification) return "";
        var b = md.GetBlobReader(md.GetTypeSpecification((TypeSpecificationHandle)h).Signature);
        for (int i = 0; b.RemainingBytes > 0 && i < 3; i++)
        {
            byte e = b.ReadByte();
            if (e == 0x12 || e == 0x11) return TypeName(b.ReadTypeHandle());     // CLASS, VALUETYPE
            if (e != 0x15 && e != 0x1D && e != 0x10) break;                      // GENERICINST, SZARRAY, BYREF
        }
        return "";
    }

    foreach (var th in md.TypeDefinitions)
    {
        var t = md.GetTypeDefinition(th);
        string tn = DefName(th);
        var rec = new TypeRec { IsInterface = (t.Attributes & TypeAttributes.Interface) != 0 };
        types[tn] = rec;
        if (!t.BaseType.IsNil) rec.Bases.Add(TypeName(t.BaseType));
        foreach (var ih in t.GetInterfaceImplementations()) rec.Bases.Add(TypeName(md.GetInterfaceImplementation(ih).Interface));
        foreach (var mh in t.GetMethods())
        {
            var m = md.GetMethodDefinition(mh);
            string mn = md.GetString(m.Name);
            bool isAbstract = (m.Attributes & MethodAttributes.Abstract) != 0;
            var sp = new List<(int Off, int Line)>();
            string file = "";
            var dbg = sym.GetMethodDebugInformation(mh);
            if (!dbg.SequencePointsBlob.IsNil)
                foreach (var s in dbg.GetSequencePoints())
                {
                    if (s.IsHidden) continue;
                    if (file == "") file = Doc(sym, s.Document);
                    sp.Add((s.Offset, s.StartLine));
                }
            if (file != "" && rec.File == "") rec.File = file;
            rec.Methods[mn.Split('.')[^1]] = isAbstract ? "" : file;
            if (m.RelativeVirtualAddress == 0 || file == "") continue;
            var il = pe.GetMethodBody(m.RelativeVirtualAddress).GetILReader();
            while (il.RemainingBytes > 0)
            {
                int at = il.Offset;
                byte b = il.ReadByte();
                var op = b == 0xFE ? two[il.ReadByte()] : one[b];
                if (op == OpCodes.Call || op == OpCodes.Callvirt || op == OpCodes.Newobj)
                {
                    EntityHandle h = MetadataTokens.EntityHandle(il.ReadInt32());
                    if (h.Kind == HandleKind.MethodSpecification) h = md.GetMethodSpecification((MethodSpecificationHandle)h).Method;
                    string cls, name; BlobHandle sig;
                    if (h.Kind == HandleKind.MethodDefinition)
                    {
                        var d = md.GetMethodDefinition((MethodDefinitionHandle)h);
                        cls = DefName(d.GetDeclaringType()); name = md.GetString(d.Name); sig = d.Signature;
                    }
                    else if (h.Kind == HandleKind.MemberReference)
                    {
                        var r = md.GetMemberReference((MemberReferenceHandle)h);
                        cls = TypeName(r.Parent); name = md.GetString(r.Name); sig = r.Signature;
                    }
                    else continue;
                    int line = 0;
                    foreach (var (off, l) in sp) { if (off > at) break; line = l; }
                    var br = md.GetBlobReader(sig);
                    byte hd = br.ReadByte();
                    if ((hd & 0x10) != 0) br.ReadCompressedInteger();
                    pending.Add(new CallRec(tn, mn, file, line, cls, name == ".ctor" ? "<init>" : name, br.ReadCompressedInteger(),
                                            (hd & 0x20) == 0 && op != OpCodes.Newobj, op == OpCodes.Callvirt));
                    continue;
                }
                switch (op.OperandType)
                {
                    case OperandType.InlineNone: break;
                    case OperandType.ShortInlineBrTarget: case OperandType.ShortInlineI: case OperandType.ShortInlineVar: il.Offset += 1; break;
                    case OperandType.InlineVar: il.Offset += 2; break;
                    case OperandType.InlineI8: case OperandType.InlineR: il.Offset += 8; break;
                    case OperandType.InlineSwitch: { int k = il.ReadInt32(); il.Offset += 4 * k; break; }
                    default: il.Offset += 4; break;
                }
            }
        }
    }
}

var subs = new Dictionary<string, List<string>>();
foreach (var (n, t) in types)
    foreach (string s in t.Bases)
        if (types.ContainsKey(s)) { if (!subs.TryGetValue(s, out var l)) subs[s] = l = new(); l.Add(n); }

IEnumerable<string> Below(string t)
{
    var done = new HashSet<string>(); var todo = new Stack<string>([t]);
    while (todo.Count > 0)
        foreach (string x in subs.GetValueOrDefault(todo.Pop()) ?? [])
            if (done.Add(x)) { todo.Push(x); yield return x; }
}
string Declaring(string t, string m)
{
    var done = new HashSet<string>();        // IFoo<T> and IFoo share a name here, so the hierarchy may contain a cycle
    for (var todo = new Queue<string>([t]); todo.Count > 0;)
    {
        string x = todo.Dequeue();
        if (!done.Add(x)) continue;
        if (!types.TryGetValue(x, out var r)) continue;
        if (r.Methods.ContainsKey(m)) return x;
        foreach (string s in r.Bases) todo.Enqueue(s);
    }
    return t;
}

var json = new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
using var w = new StreamWriter(Console.OpenStandardOutput(), new System.Text.UTF8Encoding(false));
foreach (var c in pending)
{
    if (c.Name.StartsWith("get_") || c.Name.StartsWith("set_")) continue;        // property access is not a call in the source
    string owner = c.Type, fn = c.Method;
    // lambdas, iterators, async methods, and local functions live in generated members named <Method>...
    foreach (string part in (owner + "+" + fn).Split('+'))
        if (part.StartsWith('<') && part.IndexOf('>') is > 1 and var k) { fn = part[1..k]; break; }
    owner = string.Join("::", owner.Split('+').Where(p => !p.StartsWith('<')).Select(p => p.Split('.')[^1]));
    string last = owner.Split("::")[^1];
    fn = fn == ".ctor" ? last : fn == ".cctor" ? "<static>" : fn.Split('.')[^1];
    string key = c.Name == "<init>" ? ".ctor" : c.Name;
    string decl = Declaring(c.Cls, key);
    var targets = new List<string[]>(); bool dyn = false;
    if (types.TryGetValue(decl, out var tr))
    {
        var impl = new HashSet<string>();
        bool body = tr.Methods.GetValueOrDefault(key, "") != "";
        if (body) impl.Add(decl);
        if (c.Virtual && (tr.IsInterface || !body))
        {
            dyn = true;
            foreach (string s in Below(decl)) if (types[s].Methods.GetValueOrDefault(key, "") != "") impl.Add(s);
        }
        foreach (string s in impl)
        {
            string q = string.Join("::", s.Split('+').Select(p => p.Split('.')[^1]));
            targets.Add([types[s].Methods[key], q, key == ".ctor" ? q.Split("::")[^1] : c.Name]);
        }
    }
    w.WriteLine(JsonSerializer.Serialize(new { caller = $"src:{c.File}::{owner}::{fn}", cls = c.Cls.Split('.')[^1].Replace('+', '$'), method = c.Name,
        file = c.File, line = c.Line, dyn, argc = c.Argc, iface = dyn ? decl.Split('.')[^1] : "", @static = c.Static, targets }, json));
}

static string Clean(string n) => n.Split('`')[0];
static string Join(string ns, string n) => ns == "" ? n : ns + "." + n;

class TypeRec
{
    public bool IsInterface; public string File = "";
    public List<string> Bases = new();
    public Dictionary<string, string> Methods = new();
}
record CallRec(string Type, string Method, string File, int Line, string Cls, string Name, int Argc, bool Static, bool Virtual);
