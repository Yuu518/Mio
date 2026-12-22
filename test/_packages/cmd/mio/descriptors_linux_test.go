package main

import (
	"bytes"
	"os"
	"strconv"
	"syscall"
	"testing"
)

func TestPrepareDescriptors(t *testing.T) {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	if limit.Cur < 256 {
		t.Skip("low descriptor limit")
	}
	before, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip(err)
	}
	prepareDescriptors(128)
	after, err := os.ReadDir("/proc/self/fd")
	if err != nil || len(after) != len(before) {
		t.Fatal(len(before), len(after), err)
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for line := range bytes.Lines(data) {
		if value, ok := bytes.CutPrefix(line, []byte("FDSize:")); ok {
			size, err := strconv.Atoi(string(bytes.TrimSpace(value)))
			if err != nil || size < 256 {
				t.Fatal(size, err)
			}
			return
		}
	}
	t.Fatal("missing FDSize")
}
