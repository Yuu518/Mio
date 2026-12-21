package testutil

import (
	"os"
	"runtime"
	"testing"
	"time"
)

func Dir(t testing.TB) string {
	t.Helper()
	path := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Cleanup(func() {
			end := time.Now().Add(time.Second)
			for {
				err := os.RemoveAll(path)
				if err == nil {
					return
				}
				if time.Now().After(end) {
					t.Error(err)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
	return path
}
