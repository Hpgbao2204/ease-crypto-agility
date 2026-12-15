// gocg builds a call graph of a Go module and writes one JSON object per edge whose caller belongs to the module.
//
// Usage: gocg -dir <module root> -prefix <module path prefix> [-algo vta|cha] > edges.jsonl
//
// Each edge carries the caller, the callee, the call position, and whether the call is dynamic
// (interface method or function value), which the agility classifier uses as dispatch evidence.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

type edge struct {
	Caller  string `json:"caller"`
	Callee  string `json:"callee"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Dynamic bool   `json:"dyn"`
	Iface   string `json:"iface,omitempty"` // static interface type of an invoke-mode call
}

type fn struct {
	Name    string `json:"fn"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	End     int    `json:"end"`
	Params  string `json:"sig"`
	Pkg     string `json:"pkg"`
	Exports bool   `json:"exported"`
}

// env selects the module mode: the repository's own go.work when it has one (development snapshots resolve
// sibling modules such as api/ locally), otherwise module mode with dependency resolution allowed.
func env(dir string, cgo bool) []string {
	e := append(os.Environ(), "CGO_ENABLED="+map[bool]string{true: "1", false: "0"}[cgo])
	if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
		fmt.Fprintln(os.Stderr, "mode: workspace (go.work)")
		return append(e, "GOWORK="+filepath.Join(dir, "go.work"), "GOFLAGS=-buildvcs=false")
	}
	fmt.Fprintln(os.Stderr, "mode: module")
	return append(e, "GOWORK=off", "GOFLAGS=-mod=mod -buildvcs=false")
}

func main() {
	dir := flag.String("dir", ".", "module root")
	prefix := flag.String("prefix", "", "package path prefix of the client")
	algo := flag.String("algo", "vta", "vta or cha")
	fnOut := flag.String("functions", "", "also write the client's functions (with signatures) to this file")
	cgo := flag.Bool("cgo", false, "enable cgo (needs a C compiler)")
	flag.Parse()
	if abs, err := filepath.Abs(*dir); err == nil {
		*dir = abs
	}
	t0 := time.Now()

	cfg := &packages.Config{
		Mode:  packages.LoadAllSyntax,
		Dir:   *dir,
		Tests: false,
		Env:   env(*dir, *cgo),
	}
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		fmt.Fprintln(os.Stderr, "load:", err)
		os.Exit(1)
	}
	nerr := 0
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		for _, e := range p.Errors {
			if nerr < 20 {
				fmt.Fprintf(os.Stderr, "  pkg error %s: %v\n", p.PkgPath, e)
			}
			nerr++
		}
	})
	ill := 0
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		if p.IllTyped && strings.HasPrefix(p.PkgPath, strings.TrimSuffix(*prefix, "/")) {
			ill++
		}
	})
	fmt.Fprintf(os.Stderr, "loaded %d packages (%d errors, %d ill-typed client packages) in %s\n", len(pkgs), nerr, ill, time.Since(t0).Round(time.Second))

	prog, _ := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()
	all := ssautil.AllFunctions(prog)
	fmt.Fprintf(os.Stderr, "ssa: %d functions in %s\n", len(all), time.Since(t0).Round(time.Second))

	var cg *callgraph.Graph
	if *algo == "cha" {
		cg = cha.CallGraph(prog)
	} else {
		cg = vta.CallGraph(all, cha.CallGraph(prog))
	}
	cg.DeleteSyntheticNodes()
	fmt.Fprintf(os.Stderr, "callgraph (%s): %d nodes in %s\n", *algo, len(cg.Nodes), time.Since(t0).Round(time.Second))

	pkgPath := func(f *ssa.Function) string { // instantiated generics and nested functions inherit their origin's package
		for f != nil {
			if f.Pkg != nil {
				return f.Pkg.Pkg.Path()
			}
			if o := f.Origin(); o != nil && o != f {
				f = o
			} else {
				f = f.Parent()
			}
		}
		return ""
	}
	inClient := func(f *ssa.Function) bool { return strings.HasPrefix(pkgPath(f)+"/", *prefix) }
	rel := func(p string) string {
		if r, err := filepath.Rel(*dir, p); err == nil && !strings.HasPrefix(r, "..") {
			return filepath.ToSlash(r)
		}
		return filepath.ToSlash(p)
	}

	w := bufio.NewWriterSize(os.Stdout, 1<<20)
	defer w.Flush()
	enc := json.NewEncoder(w)
	n := 0
	for f, node := range cg.Nodes {
		if !inClient(f) {
			continue
		}
		for _, e := range node.Out {
			site := e.Site
			ed := edge{Caller: f.String(), Callee: e.Callee.Func.String()}
			if site != nil {
				pos := prog.Fset.Position(site.Pos())
				ed.File, ed.Line = rel(pos.Filename), pos.Line
				c := site.Common()
				ed.Dynamic = c.IsInvoke() || c.StaticCallee() == nil
				if c.IsInvoke() {
					ed.Iface = c.Value.Type().String()
				}
			}
			_ = enc.Encode(ed)
			n++
		}
	}
	if *fnOut != "" {
		fo, err := os.Create(*fnOut)
		if err == nil {
			fw := bufio.NewWriter(fo)
			fe := json.NewEncoder(fw)
			for f := range all {
				if !inClient(f) || f.Synthetic != "" {
					continue
				}
				pos := prog.Fset.Position(f.Pos())
				end := pos.Line
				if f.Syntax() != nil {
					end = prog.Fset.Position(f.Syntax().End()).Line
				}
				_ = fe.Encode(fn{f.String(), rel(pos.Filename), pos.Line, end, f.Signature.String(), pkgPath(f), f.Object() != nil && f.Object().Exported()})
			}
			fw.Flush()
			fo.Close()
		}
	}
	fmt.Fprintf(os.Stderr, "wrote %d edges in %s\n", n, time.Since(t0).Round(time.Second))
}
