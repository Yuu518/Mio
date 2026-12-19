package logging

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"mio/config"
)

type logFile struct {
	path          string
	options       config.Rotation
	file          *os.File
	buffer        *bufio.Writer
	size          int64
	start         time.Time
	last          time.Time
	retry         time.Time
	failure       error
	archiveErrors atomic.Uint64
	work          chan struct{}
	done          chan struct{}
}

func openFile(path string, options config.Rotation) (*logFile, error) {
	if options.MaxSize <= 0 || options.Interval <= 0 || options.MaxAge <= 0 || options.MaxBackups < 1 {
		return nil, errors.New("invalid log rotation settings")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f := &logFile{path: path, options: options, work: make(chan struct{}, 1), done: make(chan struct{})}
	if err := f.open(); err != nil {
		return nil, err
	}
	go f.maintain()
	f.schedule()
	return f, nil
}

func (f *logFile) open() error {
	if info, err := os.Lstat(f.path); err == nil && !info.Mode().IsRegular() {
		return errors.New("log.output must be a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fd, err := os.OpenFile(f.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	info, err := fd.Stat()
	if err != nil {
		fd.Close()
		return err
	}
	f.file, f.size, f.start = fd, info.Size(), info.ModTime()
	if f.buffer == nil {
		f.buffer = bufio.NewWriterSize(fd, 64<<10)
	} else {
		f.buffer.Reset(fd)
	}
	f.failure = nil
	return nil
}

func (f *logFile) fail(err error) error {
	if f.file != nil {
		f.file.Close()
		f.file = nil
	}
	f.failure = err
	f.retry = time.Now().Add(time.Second)
	return err
}

func (f *logFile) prepare(now time.Time, incoming int64) error {
	if f.file == nil {
		if now.Before(f.retry) {
			return f.failure
		}
		if err := f.open(); err != nil {
			return f.fail(err)
		}
	}
	if f.size == 0 || f.size+incoming <= int64(f.options.MaxSize) && now.Sub(f.start) < f.options.Interval {
		return nil
	}
	if err := f.buffer.Flush(); err != nil {
		return f.fail(err)
	}
	err := f.file.Close()
	f.file = nil
	if err != nil {
		return f.fail(err)
	}
	name, err := f.archiveName(now)
	if err != nil {
		return f.fail(err)
	}
	if err := os.Rename(f.path, name); err != nil {
		return f.fail(err)
	}
	f.schedule()
	if err := f.open(); err != nil {
		return f.fail(err)
	}
	return nil
}

func (f *logFile) Write(p []byte) (int, error) {
	now := time.Now()
	if err := f.prepare(now, int64(len(p))); err != nil {
		return 0, err
	}
	if f.size == 0 {
		f.start = now
	}
	n, err := f.buffer.Write(p)
	f.size += int64(n)
	if err != nil {
		return n, f.fail(err)
	}
	return n, nil
}

func (f *logFile) tick(now time.Time) error {
	if err := f.prepare(now, 0); err != nil {
		return err
	}
	if err := f.buffer.Flush(); err != nil {
		return f.fail(err)
	}
	return nil
}

func (f *logFile) Close() error {
	err := f.failure
	if f.file != nil {
		err = errors.Join(f.buffer.Flush(), f.file.Close())
	}
	close(f.work)
	<-f.done
	return err
}
