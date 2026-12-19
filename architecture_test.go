package mio_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestDependencyBoundaries(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != "." && (strings.HasPrefix(entry.Name(), ".") || entry.Name() == "vendor") {
				return filepath.SkipDir
			}
			if path == "internal" {
				t.Error("core packages belong at the module root")
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(path))
		concrete := strings.HasPrefix(dir, "protocol/")
		core := !concrete && !strings.HasPrefix(dir, "adapter/")
		test := strings.HasSuffix(path, "_test.go")
		for _, spec := range file.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			host, _, _ := strings.Cut(name, "/")
			foreign := strings.Contains(host, ".")
			sing := false
			for _, part := range strings.Split(name, "/") {
				if part == "sing" || strings.HasPrefix(part, "sing-") {
					sing = true
				}
				if part == "sing-box" {
					t.Errorf("%s imports sing-box via %s", path, name)
				}
			}
			switch {
			case strings.HasPrefix(name, "mio/internal/"):
				t.Errorf("%s imports a retired package %s", path, name)
			case foreign && sing && !concrete:
				t.Errorf("%s imports %s outside a protocol adapter", path, name)
			case core && foreign:
				t.Errorf("%s imports external dependency %s directly", path, name)
			case !test && !concrete && strings.HasPrefix(name, "mio/protocol/") && !(dir == "cmd/mio" && name == "mio/protocol/builtin"):
				t.Errorf("%s depends on concrete protocol %s", path, name)
			case !test && concrete && dir != "protocol/builtin" && strings.HasPrefix(name, "mio/protocol/") && name != "mio/protocol/singbridge":
				t.Errorf("%s depends on another adapter %s", path, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
