package win

// Static list of imports that would not resolve (winemu -imports).

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"winemu/internal/pe"
)

// MissingImport is an import that a run would not find.
type MissingImport struct {
	DLL    string // lower case
	Func   string // name or "#ordinal"; "" if the DLL itself is not found
	Delay  bool   // only delay-loaded
	Module string // file that imports it
}

func (m MissingImport) String() string {
	s := m.DLL + " not found"
	if m.Func != "" {
		s = m.DLL + "!" + m.Func
	}
	if m.Delay {
		s += " (delay-load)"
	}
	return s + " [" + m.Module + "]"
}

// MissingImports lists the imports (delay-loaded ones included) of the
// program exe and of the native DLLs it would load that have no
// implementation, sorted by importing file (the program first, then in load
// order), DLL and name. Nothing is run and no prefix is created.
func MissingImports(exe, prefix string) ([]MissingImport, error) {
	abs, err := filepath.Abs(exe)
	if err != nil {
		return nil, err
	}
	e := &Emu{exeHost: abs}
	e.fs = fsAt(e, prefix)
	e.env = buildEnv(e)
	dirs := e.defaultDLLDirs()

	type nativeDLL struct {
		names map[string]bool
		ords  map[uint32]bool
	}
	loaded := map[string]*nativeDLL{} // by host path
	found := map[string]string{}      // DLL name -> host path of the native file ("" : none)
	var out []MissingImport
	queue := []string{abs}
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		f, err := pe.Parse(data)
		if err == nil && f.Dirs[pe.DirCLR].VA != 0 && path == abs {
			err = pe.ErrManaged
		}
		var imps []pe.Import
		if err == nil {
			imps, err = f.Imports(data)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		mod := filepath.Base(path)
		var miss []MissingImport
		for _, i := range imps {
			key := normDLL(i.DLL)
			host := ""
			if !alwaysBuiltin(key) {
				var ok bool
				if host, ok = found[key]; !ok {
					host = e.findDLLFile(dllFileName(strings.TrimSpace(i.DLL)), dirs)
					found[key] = host
				}
			}
			m := MissingImport{DLL: key, Func: i.Func(), Delay: i.Delay, Module: mod}
			if host == "" {
				if !builtinDLL(key) {
					m.Func = ""
					miss = append(miss, m)
				} else if m.Func != "" && !BuiltinHas(key, m.Func) {
					miss = append(miss, m)
				}
				continue
			}
			n := loaded[host]
			if n == nil {
				n = &nativeDLL{}
				loaded[host] = n
				data, err := os.ReadFile(host)
				if err != nil {
					return nil, err
				}
				df, err := pe.Parse(data)
				if err == nil {
					n.names, n.ords, err = df.Exports(data)
				}
				if err != nil {
					return nil, fmt.Errorf("%s: %w", filepath.Base(host), err)
				}
				queue = append(queue, host)
			}
			if i.ByOrdinal && !n.ords[uint32(i.Ordinal)] || !i.ByOrdinal && i.Name != "" && !n.names[i.Name] {
				miss = append(miss, m)
			}
		}
		sort.SliceStable(miss, func(a, b int) bool {
			if miss[a].DLL != miss[b].DLL {
				return miss[a].DLL < miss[b].DLL
			}
			return miss[a].Func < miss[b].Func
		})
		for _, m := range miss {
			if len(out) == 0 || out[len(out)-1] != m {
				out = append(out, m)
			}
		}
	}
	return out, nil
}

// builtinDLL reports whether an emulated DLL of that name exists.
func builtinDLL(key string) bool {
	canon, _ := canonicalBuiltin(key)
	return alwaysBuiltin(key) || registry[canon] != nil
}
