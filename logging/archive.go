package logging

import (
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const archiveTime = "20060102T150405.000000000Z"

func (f *logFile) archiveName(now time.Time) (string, error) {
	stamp := now.UTC()
	if !stamp.After(f.last) {
		stamp = f.last.Add(time.Nanosecond)
	}
	for {
		name := f.path + "." + stamp.Format(archiveTime)
		_, raw := os.Lstat(name)
		_, zipped := os.Lstat(name + ".gz")
		if errors.Is(raw, os.ErrNotExist) && errors.Is(zipped, os.ErrNotExist) {
			f.last = stamp
			return name, nil
		}
		if raw != nil && !errors.Is(raw, os.ErrNotExist) {
			return "", raw
		}
		if zipped != nil && !errors.Is(zipped, os.ErrNotExist) {
			return "", zipped
		}
		stamp = stamp.Add(time.Nanosecond)
	}
}

func (f *logFile) schedule() {
	select {
	case f.work <- struct{}{}:
	default:
	}
}

func (f *logFile) maintain() {
	defer close(f.done)
	ticker := time.NewTicker(min(f.options.MaxAge, time.Hour))
	defer ticker.Stop()
	for {
		select {
		case _, ok := <-f.work:
			if !ok {
				return
			}
		case <-ticker.C:
		}
		f.cleanup(time.Now())
	}
}

func (f *logFile) cleanup(now time.Time) {
	dir := filepath.Dir(f.path)
	prefix := filepath.Base(f.path) + "."
	entries, err := os.ReadDir(dir)
	if err != nil {
		f.archiveErrors.Add(1)
		return
	}
	kept := 0
	for i := len(entries) - 1; i >= 0; i-- {
		entry := entries[i]
		stamp, ok := strings.CutPrefix(entry.Name(), prefix)
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		stamp, temporary := strings.CutSuffix(stamp, ".tmp")
		stamp, compressed := strings.CutSuffix(stamp, ".gz")
		if temporary && !compressed {
			continue
		}
		t, err := time.Parse(archiveTime, stamp)
		if err != nil || stamp != t.Format(archiveTime) {
			continue
		}
		name := filepath.Join(dir, entry.Name())
		if temporary || now.Sub(t) >= f.options.MaxAge || kept >= f.options.MaxBackups {
			if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				f.archiveErrors.Add(1)
			}
			continue
		}
		kept++
		if f.options.Compress && !compressed && compress(name) != nil {
			f.archiveErrors.Add(1)
		}
	}
}

func compress(path string) error {
	target := path + ".gz"
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		return os.ErrExist
	}
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	tmp, err := os.OpenFile(target+".tmp", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		in.Close()
		return err
	}
	defer os.Remove(tmp.Name())
	z, err := gzip.NewWriterLevel(tmp, gzip.BestSpeed)
	if err == nil {
		_, err = io.Copy(z, in)
		err = errors.Join(err, z.Close())
	}
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, in.Close(), tmp.Close()); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), target); err != nil {
		return err
	}
	return os.Remove(path)
}
