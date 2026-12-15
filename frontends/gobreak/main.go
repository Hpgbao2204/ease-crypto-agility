// gobreak removes one algorithm at a time from a Go module and reports what the type checker then rejects.
//
// Usage: gobreak -dir <module root> -prefix <module path prefix> -rules <json: [[regex, algorithm], ...]> > errors.jsonl
//
// The algorithm of a top-level declaration, in the client or in a dependency, is that of the first rule that matches
// its qualified name. For every algorithm, its functions, methods, types, constants, and variables are deleted
// (interfaces stay, because they are not an implementation), every package that depends on a changed one is checked
// again by go/types, and each error in a client file is written with the algorithm. Errors that exist without any
// deletion are subtracted.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

type record struct {
	Alg  string `json:"alg"`
	File string `json:"file"`
	Line int    `json:"line"`
	Msg  string `json:"msg"`
}

type importer map[string]*types.Package

func (m importer) Import(p string) (*types.Package, error) {
	if q := m[p]; q != nil {
		return q, nil
	}
	return nil, fmt.Errorf("no package %s", p)
}

func main() {
	dir := flag.String("dir", ".", "module root")
	prefix := flag.String("prefix", "", "package path prefix of the client")
	rules := flag.String("rules", "", "JSON file with [regex, algorithm] pairs in order of precedence")
	flag.Parse()
	*dir, _ = filepath.Abs(*dir)
	raw, err := os.ReadFile(*rules)
	if err != nil {
		panic(err)
	}
	var pairs [][2]string
	if err := json.Unmarshal(raw, &pairs); err != nil {
		panic(err)
	}
	var rx []*regexp.Regexp
	for _, p := range pairs {
		rx = append(rx, regexp.MustCompile("^(?:"+p[0]+")"))
	}
	algOf := func(name string) string {
		for i, r := range rx {
			if r.MatchString(name) {
				return pairs[i][1]
			}
		}
		return ""
	}

	env := append(os.Environ(), "CGO_ENABLED=0")
	if _, err := os.Stat(filepath.Join(*dir, "go.work")); err == nil {
		env = append(env, "GOWORK="+filepath.Join(*dir, "go.work"), "GOFLAGS=-buildvcs=false")
	} else {
		env = append(env, "GOWORK=off", "GOFLAGS=-mod=mod -buildvcs=false")
	}
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax, Dir: *dir, Env: env}, "./...")
	if err != nil {
		panic(err)
	}
	var order []*packages.Package // dependencies first
	packages.Visit(pkgs, nil, func(p *packages.Package) { order = append(order, p) })
	client := func(p *packages.Package) bool { return strings.HasPrefix(p.PkgPath+"/", *prefix) }

	// which declarations belong to which algorithm
	type key struct {
		pkg *packages.Package
		alg string
	}
	touched := map[key]bool{}
	algs := map[string]int{}
	declName := func(p *packages.Package, d *ast.FuncDecl) string {
		if d.Recv == nil || len(d.Recv.List) == 0 {
			return p.PkgPath + "." + d.Name.Name
		}
		t := d.Recv.List[0].Type
		for {
			switch x := t.(type) {
			case *ast.StarExpr:
				t = x.X
				continue
			case *ast.IndexExpr:
				t = x.X
				continue
			case *ast.IndexListExpr:
				t = x.X
				continue
			case *ast.ParenExpr:
				t = x.X
				continue
			}
			break
		}
		if id, ok := t.(*ast.Ident); ok {
			return p.PkgPath + "." + id.Name + "." + d.Name.Name
		}
		return p.PkgPath + "." + d.Name.Name
	}
	isInterface := func(s ast.Spec) bool {
		t, ok := s.(*ast.TypeSpec)
		if !ok {
			return false
		}
		_, ok = t.Type.(*ast.InterfaceType)
		return ok
	}
	specAlg := func(p *packages.Package, s ast.Spec) string {
		switch x := s.(type) {
		case *ast.TypeSpec:
			if isInterface(s) {
				return ""
			}
			return algOf(p.PkgPath + "." + x.Name.Name + ".")
		case *ast.ValueSpec:
			if len(x.Names) == 1 {
				return algOf(p.PkgPath + "." + x.Names[0].Name)
			}
		}
		return ""
	}
	for _, p := range order {
		for _, f := range p.Syntax {
			for _, d := range f.Decls {
				switch x := d.(type) {
				case *ast.FuncDecl:
					if a := algOf(declName(p, x)); a != "" && x.Name.Name != "init" {
						touched[key{p, a}] = true
						algs[a]++
					}
				case *ast.GenDecl:
					for _, s := range x.Specs {
						if a := specAlg(p, s); a != "" {
							touched[key{p, a}] = true
							algs[a]++
						}
					}
				}
			}
		}
	}

	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	enc := json.NewEncoder(out)
	rel := func(p string) string {
		if r, err := filepath.Rel(*dir, p); err == nil && !strings.HasPrefix(r, "..") {
			return filepath.ToSlash(r)
		}
		return ""
	}

	run := func(alg string) map[record]bool {
		changed := map[string]*types.Package{}
		errs := map[record]bool{}
		for _, p := range order {
			if p.Types == nil || len(p.Syntax) == 0 || p.PkgPath == "unsafe" {
				continue
			}
			need := alg == "" && client(p) || touched[key{p, alg}]
			imp := importer{}
			for path, q := range p.Imports {
				imp[path] = q.Types
				if path == "unsafe" {
					imp[path] = types.Unsafe
				}
				if c := changed[q.ID]; c != nil {
					imp[path] = c
					need = true
				}
			}
			if !need {
				continue
			}
			var files []*ast.File
			for _, f := range p.Syntax {
				g := *f
				g.Decls = nil
				for _, d := range f.Decls {
					switch x := d.(type) {
					case *ast.FuncDecl:
						if alg != "" && x.Name.Name != "init" && algOf(declName(p, x)) == alg {
							continue
						}
					case *ast.GenDecl:
						if alg != "" && x.Tok != token.IMPORT {
							y := *x
							y.Specs = nil
							for _, s := range x.Specs {
								if specAlg(p, s) != alg {
									y.Specs = append(y.Specs, s)
								}
							}
							if len(y.Specs) == 0 {
								continue
							}
							d = &y
						}
					}
					g.Decls = append(g.Decls, d)
				}
				files = append(files, &g)
			}
			conf := types.Config{Importer: imp, Sizes: p.TypesSizes, FakeImportC: true, IgnoreFuncBodies: !client(p), Error: func(err error) {
				e, ok := err.(types.Error)
				if !ok || !client(p) || strings.Contains(e.Msg, "imported and not used") || strings.Contains(e.Msg, "declared and not used") {
					return
				}
				pos := e.Fset.Position(e.Pos)
				if f := rel(pos.Filename); f != "" {
					errs[record{alg, f, pos.Line, e.Msg}] = true
				}
			}}
			if p.Module != nil && p.Module.GoVersion != "" {
				conf.GoVersion = "go" + p.Module.GoVersion
			}
			q, _ := conf.Check(p.PkgPath, p.Fset, files, nil)
			changed[p.ID] = q
		}
		return errs
	}
	type at struct {
		file string
		line int
		msg  string
	}
	base := map[at]bool{}
	for e := range run("") {
		base[at{e.File, e.Line, e.Msg}] = true
	}
	fmt.Fprintf(os.Stderr, "%d packages, %d errors before any deletion\n", len(order), len(base))
	var names []string
	for a := range algs {
		names = append(names, a)
	}
	sort.Strings(names)
	for _, a := range names {
		n := 0
		var es []record
		for e := range run(a) {
			if !base[at{e.File, e.Line, e.Msg}] {
				es = append(es, e)
				n++
			}
		}
		sort.Slice(es, func(i, j int) bool { return es[i].File+fmt.Sprintf("%08d", es[i].Line) < es[j].File+fmt.Sprintf("%08d", es[j].Line) })
		for _, e := range es {
			enc.Encode(e)
		}
		fmt.Fprintf(os.Stderr, "%s: %d declarations deleted, %d errors in client code\n", a, algs[a], n)
	}
}
