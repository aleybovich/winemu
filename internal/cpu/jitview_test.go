package cpu

import (
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// opFnDecls parses the package's non-test sources and returns every
// top-level function with the opFn signature func(*CPU, *op) bool.
func opFnDecls(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	isPtr := func(e ast.Expr, name string) bool {
		s, ok := e.(*ast.StarExpr)
		if !ok {
			return false
		}
		id, ok := s.X.(*ast.Ident)
		return ok && id.Name == name
	}
	var names []string
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv != nil {
				continue
			}
			var params []ast.Expr
			for _, p := range fd.Type.Params.List {
				for range max(len(p.Names), 1) {
					params = append(params, p.Type)
				}
			}
			res := fd.Type.Results
			if len(params) != 2 || !isPtr(params[0], "CPU") || !isPtr(params[1], "op") ||
				res == nil || len(res.List) != 1 || len(res.List[0].Names) > 1 {
				continue
			}
			if id, ok := res.List[0].Type.(*ast.Ident); ok && id.Name == "bool" {
				names = append(names, fd.Name.Name)
			}
		}
	}
	sort.Strings(names)
	return names
}

// TestOpKindComplete: every opFn-shaped function has exactly one kind, kinds
// are named after their handler, and no two kinds share a handler.
func TestOpKindComplete(t *testing.T) {
	decls := opFnDecls(t)
	if len(decls) < 100 {
		t.Fatalf("found only %d handlers: parser filter broken?", len(decls))
	}
	var table []string
	seen := map[uintptr]OpKind{}
	for k := KindUnknown + 1; k < numKinds; k++ {
		fn := kindFns[k]
		if fn == nil {
			t.Fatalf("kind %d has no handler", k)
		}
		pc := reflect.ValueOf(fn).Pointer()
		if o, dup := seen[pc]; dup {
			t.Errorf("kinds %v and %v share a handler", o, k)
		}
		seen[pc] = k
		name := runtime.FuncForPC(pc).Name()
		name = name[strings.LastIndexByte(name, '.')+1:]
		table = append(table, name)
		if k.String() != strings.TrimPrefix(name, "op") || kindOfFn(fn) != k {
			t.Errorf("kind %d: String %q, handler %s, kindOfFn %v", k, k, name, kindOfFn(fn))
		}
	}
	sort.Strings(table)
	if strings.Join(table, " ") != strings.Join(decls, " ") {
		t.Errorf("kind table and handlers differ:\ntable    %v\nhandlers %v", table, decls)
	}
	if kindOfFn(nil) != KindUnknown || kindOfFn(func(*CPU, *op) bool { return false }) != KindUnknown {
		t.Error("unknown handler not KindUnknown")
	}
}

// TestOpKindNames checks the source of kindFns: every entry reads KindX: opX.
func TestOpKindNames(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "jitview.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	ast.Inspect(f, func(x ast.Node) bool {
		vs, ok := x.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "kindFns" {
			return true
		}
		for _, e := range vs.Values[0].(*ast.CompositeLit).Elts {
			kv := e.(*ast.KeyValueExpr)
			k, v := kv.Key.(*ast.Ident).Name, kv.Value.(*ast.Ident).Name
			if strings.TrimPrefix(k, "Kind") != strings.TrimPrefix(v, "op") {
				t.Errorf("kindFns entry %s: %s", k, v)
			}
			n++
		}
		return false
	})
	if n != int(numKinds)-1 {
		t.Errorf("kindFns has %d entries, want %d", n, numKinds-1)
	}
}

// TestOpKindCorpus decodes random code (the block fuzz generator) and
// requires a kind for every decoded op; it also checks the view's fields.
func TestOpKindCorpus(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	kinds := map[OpKind]int{}
	for i := range 4000 {
		code := fuzzCode(r)
		c := tMachine(t, EngineBlock, code, nil)
		b := c.decodeBlock(tCode)
		if b == nil {
			t.Fatalf("case %d: no block for % x", i, code)
		}
		if b.IP() != tCode || b.Len() != len(b.ops) || b.Instrs() != int(b.Op(b.Len()-1).Cnt) {
			t.Fatalf("case %d: block view ip %#x len %d instrs %d", i, b.IP(), b.Len(), b.Instrs())
		}
		for j := range b.Len() {
			v, o := b.Op(j), &b.ops[j]
			if v.Kind == KindUnknown {
				t.Fatalf("case %d op %d at %#x: unknown handler (code % x)", i, j, o.ip, code)
			}
			if v.IP != o.ip || v.Next != o.next || v.Disp != o.disp || v.Imm != o.imm || v.Size != o.sz ||
				v.R != o.r || v.RM != o.rm || v.RSh != o.rSh || v.RMSh != o.rmSh || v.Base != o.base ||
				v.Idx != o.idx || v.Scale != o.scale || v.Seg != o.seg || v.Sub != o.sub || v.Mem != o.mem ||
				v.Ext != o.ext || v.Cnt != o.cnt || v.Pre != o.pre || v.Extra != o.extra {
				t.Fatalf("case %d op %d: view %+v of %+v", i, j, v, *o)
			}
			kinds[v.Kind]++
		}
	}
	t.Logf("%d of %d kinds seen", len(kinds), numKinds-1)
}
