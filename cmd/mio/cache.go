package main

import (
	"errors"
	"os"
	"path/filepath"
)

var checkDirectoryAccess func(string) error

func checkCache(path string) error {
	return checkWritable(path, false)
}

func checkWritable(path string, rotate bool) error {
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info != nil && !info.Mode().IsRegular() {
		return errors.New("expected a regular file")
	}
	var existing string
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		dir, err := os.Lstat(parent)
		if errors.Is(err, os.ErrNotExist) && filepath.Dir(parent) != parent {
			continue
		}
		if err != nil {
			return err
		}
		if !dir.IsDir() {
			return errors.New("expected a directory without symbolic links")
		}
		if existing == "" {
			existing = parent
		}
		if filepath.Dir(parent) == parent {
			break
		}
	}
	if (info == nil || rotate) && checkDirectoryAccess != nil {
		if err := checkDirectoryAccess(existing); err != nil {
			return &os.PathError{Op: "write directory", Path: existing, Err: err}
		}
	}
	if info == nil {
		return nil
	}
	mode := os.O_RDWR
	if rotate {
		mode = os.O_WRONLY | os.O_APPEND
	}
	f, err := os.OpenFile(path, mode, 0)
	if err != nil {
		return err
	}
	return f.Close()
}
