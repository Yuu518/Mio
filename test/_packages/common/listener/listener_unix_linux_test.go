package listener

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func bindUnixSocket(t *testing.T, path string, kind int) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_UNIX, kind|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		syscall.Close(fd)
		t.Fatal(err)
	}
	return fd
}

func TestUnixPreserveBoundSocket(t *testing.T) {
	for _, kind := range []int{syscall.SOCK_STREAM, syscall.SOCK_DGRAM, syscall.SOCK_SEQPACKET} {
		path := filepath.Join(t.TempDir(), "bound.sock")
		fd := bindUnixSocket(t, path, kind)
		defer syscall.Close(fd)
		checkUnixPathInUse(t, path)
	}
}

func TestUnixPreserveSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "link.sock")
	target := filepath.Join(dir, "target.sock")
	syscall.Close(bindUnixSocket(t, target, syscall.SOCK_STREAM))
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	checkUnixPathInUse(t, path)
}

func checkUnixPathInUse(t *testing.T, path string) {
	t.Helper()
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenUnix(t.Context(), path)
	if err == nil {
		ln.Close()
		t.Fatal("replaced occupied path")
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatal(err)
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("occupied path changed", err)
	}
}
