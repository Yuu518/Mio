package log

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mio/option"
	"mio/test/testutil"
)

func settings(t testing.TB) option.Log {
	t.Helper()
	c, err := option.Decode([]byte("log: {output: logs/mio.log}\ndns: {listener: {enabled: true}, servers: ['udp://127.0.0.1:53']}\n"), testutil.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	return c.Log
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var reader io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		defer gz.Close()
		reader = gz
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestTimestampFormat(t *testing.T) {
	at := time.Date(2026, 12, 5, 3, 17, 26, 123456789, time.UTC)
	for _, tc := range []struct {
		format  string
		file    bool
		journal bool
		prefix  string
	}{
		{"text", false, false, "2026-12-05 11:17:26.123 +0800 INFO Mio started\n"},
		{"text", true, true, "2026-12-05 11:17:26.123 +0800 INFO Mio started\n"},
		{"text", false, true, "INFO Mio started\n"},
		{"json", true, false, `{"time":"2026-12-05T11:17:26.123+08:00","level":"INFO","msg":"Mio started"}`},
		{"json", false, false, `{"time":"2026-12-05T11:17:26.123+08:00","level":"INFO","msg":"Mio started"}`},
		{"json", false, true, `{"level":"INFO"`},
	} {
		cfg := settings(t)
		cfg.Format = tc.format
		cfg.TimeZone = "+0800"
		if !tc.file {
			cfg.Output = "stderr"
		}
		var out bytes.Buffer
		l, err := Open(cfg, &out, tc.journal)
		if err != nil {
			t.Fatal(err)
		}
		record := slog.NewRecord(at, slog.LevelInfo, "Mio started", 0)
		err = l.Handler().Handle(t.Context(), record)
		if closeErr := l.Close(); err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
		line := out.String()
		if tc.file {
			line = readLog(t, cfg.Output)
		}
		if !strings.HasPrefix(line, tc.prefix) {
			t.Errorf("expected prefix %q, got %q", tc.prefix, line)
		}
	}
}

func TestTextFields(t *testing.T) {
	cfg := settings(t)
	cfg.Output = "stdout"
	cfg.TimeZone = "-0330"
	var out bytes.Buffer
	l, err := Open(cfg, &out, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	at := time.Date(2026, 12, 5, 0, 30, 12, 0, time.UTC)
	record := slog.NewRecord(at, slog.LevelWarn, "warning\nnext line", 0)
	record.AddAttrs(slog.String("reason", "slow network"))
	h := l.With("node", 2).WithGroup("request").Handler()
	if err := h.Handle(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if want := `2026-12-04 21:00:12.000 -0330 WARN "warning\nnext line" node=2 request.reason="slow network"` + "\n"; out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

func TestJSONOnlyInFile(t *testing.T) {
	cfg := settings(t)
	cfg.Format = "json"
	var console bytes.Buffer
	for range 2 {
		l, err := Open(cfg, &console, true)
		if err != nil {
			t.Fatal(err)
		}
		l.Debug("hidden")
		l.With("name", "node").WithGroup("request").Info("visible", "id", 1)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		l.Info("after close")
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSpace(readLog(t, cfg.Output)), "\n")
	if len(lines) != 2 || console.Len() != 0 {
		t.Fatal(lines, console.String())
	}
	for _, line := range lines {
		if !json.Valid([]byte(line)) || !strings.Contains(line, `"time":`) || !strings.Contains(line, `"request":{"id":1}`) || !strings.Contains(line, `"name":"node"`) {
			t.Fatal(line)
		}
	}
}

func TestLogLevels(t *testing.T) {
	cfg := settings(t)
	for _, level := range []string{"debug", "info", "warn", "error", "off"} {
		var console bytes.Buffer
		cfg.Level, cfg.Output = level, "stderr"
		l, err := Open(cfg, &console, false)
		if err != nil {
			t.Fatal(err)
		}
		l.Debug("one")
		l.Info("two")
		l.Warn("three")
		l.Error("four")
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		want := map[string]int{"debug": 4, "info": 3, "warn": 2, "error": 1, "off": 0}
		if strings.Count(console.String(), "\n") != want[level] {
			t.Fatal(level, console.String())
		}
	}
}

func TestRetryAfterFileFailure(t *testing.T) {
	cfg := settings(t)
	f, err := openFile(cfg.Output, cfg.Rotation)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("buffered\n")); err != nil {
		t.Fatal(err)
	}
	if err := f.tick(time.Now()); err == nil {
		t.Fatal("missing flush error")
	}
	if _, err := f.Write([]byte("during backoff\n")); err == nil {
		t.Fatal("retried immediately")
	}
	if err := f.tick(f.retry.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("recovered\n")); err != nil {
		t.Fatal(err)
	}
	if err := f.tick(time.Now()); err != nil || readLog(t, cfg.Output) != "recovered\n" {
		t.Fatal("did not resume logging", err)
	}
}

func TestSizeRotationAndCompression(t *testing.T) {
	cfg := settings(t)
	cfg.Rotation.MaxSize = 1024
	l, err := Open(cfg, io.Discard, false)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		l.Info("rotation", "id", i, "body", strings.Repeat("x", 360))
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(cfg.Output + ".*")
	if err != nil || len(files) < 2 {
		t.Fatal(files, err)
	}
	var lines int
	for _, f := range append(files, cfg.Output) {
		if f != cfg.Output && !strings.HasSuffix(f, ".gz") {
			t.Fatal(f)
		}
		data := readLog(t, f)
		if len(data) > 1024 || !strings.HasSuffix(data, "\n") {
			t.Fatal("invalid log boundary", f)
		}
		lines += strings.Count(data, " INFO rotation ")
	}
	if lines != 12 {
		t.Fatal(lines)
	}
}

func TestArchiveNameCollision(t *testing.T) {
	f := &logFile{path: filepath.Join(testutil.Dir(t), "mio.log")}
	now := time.Now().UTC()
	for i, ext := range []string{"", ".gz"} {
		if err := os.WriteFile(f.path+"."+now.Add(time.Duration(i)).Format(archiveTime)+ext, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for i := 2; i <= 3; i++ {
		name, err := f.archiveName(now)
		if err != nil || name != f.path+"."+now.Add(time.Duration(i)).Format(archiveTime) {
			t.Fatal(name, err)
		}
	}
}

func TestTimedRotationAndRetention(t *testing.T) {
	cfg := settings(t)
	cfg.Rotation.MaxBackups = 2
	cfg.Rotation.Compress = false
	now := time.Now()
	if err := os.MkdirAll(filepath.Dir(cfg.Output), 0700); err != nil {
		t.Fatal(err)
	}
	archive := func(age time.Duration) string {
		return cfg.Output + "." + now.Add(-age).UTC().Format(archiveTime)
	}
	old := archive(30*24*time.Hour) + ".gz"
	extra, keep := archive(2*time.Hour), archive(time.Hour)
	for _, file := range []string{cfg.Output, old, extra, keep, cfg.Output + ".manual", cfg.Output + ".123.gz"} {
		if err := os.WriteFile(file, []byte("previous\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(cfg.Output, now, now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	l, err := Open(cfg, io.Discard, false)
	if err != nil {
		t.Fatal(err)
	}
	l.Info("next")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{old, extra} {
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatal(file, err)
		}
	}
	for _, file := range []string{keep, cfg.Output + ".manual", cfg.Output + ".123.gz"} {
		if raw, err := os.ReadFile(file); err != nil || string(raw) != "previous\n" {
			t.Fatal("unexpected file change", file, err)
		}
	}
	if data := readLog(t, cfg.Output); !strings.Contains(data, " INFO next") || strings.Contains(data, "previous") {
		t.Fatal(data)
	}
}

type blockedValue struct {
	started chan struct{}
	release chan struct{}
}

func (b blockedValue) LogValue() slog.Value {
	close(b.started)
	<-b.release
	return slog.StringValue("resumed")
}

func TestBoundedQueueAndClose(t *testing.T) {
	cfg := settings(t)
	cfg.Rotation.Compress = false
	l, err := Open(cfg, io.Discard, false)
	if err != nil {
		t.Fatal(err)
	}
	v := blockedValue{make(chan struct{}), make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.Info("hold", "value", v)
		<-v.started
		for range cap(l.queue.events) + 50 {
			l.Info("queued")
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		close(v.release)
		l.Close()
		t.Fatal("producer waited for the logging worker")
	}
	dropped := l.queue.dropped[1].Load()
	close(v.release)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	data := readLog(t, cfg.Output)
	if dropped != 50 || !strings.Contains(data, "log records dropped") || !strings.Contains(data, "count=50") || strings.Count(data, " INFO queued") != cap(l.queue.events) {
		t.Fatal("queue overflow or drain failure", dropped)
	}
}

func TestConcurrentShutdown(t *testing.T) {
	cfg := settings(t)
	l, err := Open(cfg, io.Discard, false)
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 1000 {
				l.Info("test")
			}
		})
	}
	for range 2 {
		workers.Go(func() {
			if err := l.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	workers.Wait()
}

func TestLevelChangeAndFile(t *testing.T) {
	cfg := settings(t)
	cfg.Level = "off"
	l, err := Open(cfg, io.Discard, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	child := l.With("node", "main")
	if _, err = os.Stat(cfg.Output); !os.IsNotExist(err) {
		t.Fatal("unexpected log file")
	}
	if err = os.MkdirAll(cfg.Output, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = PrepareLevel(l.Handler(), "debug"); err == nil || l.Enabled(t.Context(), slog.LevelError) {
		t.Fatal("failed activation")
	}
	if err = os.Remove(cfg.Output); err != nil {
		t.Fatal(err)
	}
	apply, err := PrepareLevel(l.Handler(), "debug")
	if err != nil {
		t.Fatal(err)
	}
	child.Error("before")
	apply()
	child.Debug("visible")
	apply, err = PrepareLevel(l.Handler(), "off")
	if err != nil {
		t.Fatal(err)
	}
	apply()
	child.Error("after")
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	if data := readLog(t, cfg.Output); strings.Count(data, "\n") != 1 || !strings.Contains(data, "DEBUG visible node=main") {
		t.Fatal(data)
	}
}

func TestDebugQueueReserve(t *testing.T) {
	cfg := settings(t)
	cfg.Output = "stdout"
	cfg.Level = "debug"
	var buf bytes.Buffer
	l, err := Open(cfg, &buf, false)
	if err != nil {
		t.Fatal(err)
	}
	v := blockedValue{make(chan struct{}), make(chan struct{})}
	l.Info("waiting", "v", v)
	<-v.started
	for range cap(l.queue.events) {
		l.Debug("detail")
	}
	l.Info("summary")
	l.Warn("problem")
	close(v.release)
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	data := buf.String()
	for _, part := range []string{"INFO summary", "WARN problem", "log records dropped severity=DEBUG count=512"} {
		if !strings.Contains(data, part) {
			t.Fatal(part)
		}
	}
}

func TestLogRedaction(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		cfg := settings(t)
		cfg.Output = "stdout"
		cfg.Level = "warn"
		cfg.Format = format
		var output bytes.Buffer
		l, err := Open(cfg, &output, false)
		if err != nil {
			t.Fatal(err)
		}
		l.Warn("connection.failed", "network", "tcp", "user", 123, "inbound", "test\nfake", "destination", "hidden.example", "reason", "timeout", "source", "127.0.0.1:12")
		if err = l.Close(); err != nil {
			t.Fatal(err)
		}
		data := output.String()
		if strings.Contains(data, "hidden") || strings.Contains(data, "user") || strings.Contains(data, "127.0.0.1") || strings.Count(data, "\n") != 1 || !strings.Contains(data, "timeout") {
			t.Fatal(data)
		}
	}
}
