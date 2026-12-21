package test

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func packageOverlay(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("test/overlay.json")
	if err != nil {
		t.Fatal(err)
	}
	var overlay struct{ Replace map[string]string }
	if err := json.Unmarshal(data, &overlay); err != nil {
		t.Fatal(err)
	}
	return overlay.Replace
}

func TestDependencyBoundaries(t *testing.T) {
	t.Chdir("..")
	overlay := packageOverlay(t)
	delete(overlay, "test/packages_test.go")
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
		name := filepath.ToSlash(path)
		if target, ok := strings.CutPrefix(name, "test/_packages/"); ok {
			if overlay[target] != name {
				t.Errorf("%s missing from test/overlay.json", name)
			}
			delete(overlay, target)
			name = target
		} else if strings.HasSuffix(name, "_test.go") && !strings.HasPrefix(name, "test/") && !strings.HasPrefix(name, "tools/") {
			t.Errorf("%s belongs under test/", name)
		}
		dir := filepath.ToSlash(filepath.Dir(name))
		if strings.HasPrefix(dir, "test/transport/") {
			dir = strings.TrimPrefix(dir, "test/")
		}
		concrete := strings.HasPrefix(dir, "protocol/")
		client := dir == "test/client"
		core := !concrete && !client
		switch dir {
		case "dns/transport", "test/testdns",
			"common/acme", "common/identifier", "common/kv", "common/metrics", "common/ratelimit", "common/yaml",
			"transport/http2", "transport/websocket", "transport/sip003", "transport/xtransport":
			core = false
		}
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
			case !test && !strings.HasPrefix(dir, "test/") && strings.HasPrefix(name, "mio/test/"):
				t.Errorf("%s depends on test code %s", path, name)
			case foreign && sing && !concrete && !client:
				t.Errorf("%s imports %s outside a protocol adapter", path, name)
			case core && foreign:
				t.Errorf("%s imports external dependency %s directly", path, name)
			case !test && name == "mio/include" && dir != "cmd/mio":
				t.Errorf("%s depends on the protocol registry", path)
			case !test && !concrete && dir != "include" && strings.HasPrefix(name, "mio/protocol/"):
				t.Errorf("%s depends on concrete protocol %s", path, name)
			case !test && concrete && strings.HasPrefix(name, "mio/protocol/") && name != "mio/protocol/singbridge":
				t.Errorf("%s depends on another adapter %s", path, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range overlay {
		t.Errorf("missing test file %s", name)
	}
}
