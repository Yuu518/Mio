package test

import (
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func TestPackages(t *testing.T) {
	t.Chdir("..")
	var packages []string
	for target, source := range packageOverlay(t) {
		if source != "" {
			packages = append(packages, "./"+filepath.ToSlash(filepath.Dir(target)))
		}
	}
	if len(packages) == 0 {
		t.Fatal("no package tests registered")
	}
	slices.Sort(packages)
	args := []string{"test", "-overlay=test/overlay.json", "-count=1"}
	cmd := exec.CommandContext(t.Context(), "go", append(args, slices.Compact(packages)...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	} else {
		t.Logf("\n%s", out)
	}
}
