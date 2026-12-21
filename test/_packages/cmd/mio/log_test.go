package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	logging "mio/log"
	"mio/option"
	"mio/test/testutil"
)

func TestFileLogCommand(t *testing.T) {
	if mode := os.Getenv("MIO_TEST_LOG_COMMAND"); mode != "" {
		os.Args = []string{"mio", mode, "-D", ".", "-systemd"}
		main()
		os.Exit(0)
	}
	dir := testutil.Dir(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	write := func(output string) {
		t.Helper()
		body := "log: {format: json, output: " + output + "}\ndns: {listener: {enabled: true}, servers: ['udp://127.0.0.1:53']}\n"
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	invoke := func(mode string, fail bool, diagnostic string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestFileLogCommand$")
		cmd.Env = append(os.Environ(), "MIO_TEST_LOG_COMMAND="+mode, "NOTIFY_SOCKET=")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if diagnostic == "" && len(out) != 0 || !strings.Contains(string(out), diagnostic) || !fail && err != nil || fail && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
			t.Fatal(mode, string(out), err)
		}
	}
	write("logs/mio.log")
	invoke("check", false, "")
	if _, err := os.Stat(filepath.Join(dir, "logs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("check created a log directory")
	}
	invoke("run", true, "")
	line, err := os.ReadFile(filepath.Join(dir, "logs", "mio.log"))
	if err != nil || !strings.Contains(string(line), "invalid systemd notification socket") || !bytes.Contains(line, []byte(`"level":"ERROR"`)) || line[0] != '{' {
		t.Fatal(string(line), err)
	}
	if err := os.Mkdir(filepath.Join(dir, "invalid.log"), 0700); err != nil {
		t.Fatal(err)
	}
	write("invalid.log")
	invoke("run", true, "log.output")
}

func TestJournalEventFormats(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		var sink bytes.Buffer
		logger, err := logging.Open(option.Log{Output: "stderr", Level: "debug", Format: format}, journalWriter{&sink}, true)
		if err != nil {
			t.Fatal(err)
		}
		logger.Debug("dial.connecting")
		logger.Info("service.started", "duration_ms", 2)
		logger.Warn("panel.sync_failed")
		logger.Error("state.checkpoint_failed")
		if err = logger.Close(); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(sink.String()), "\n")
		if len(lines) != 4 {
			t.Fatal(sink.String())
		}
		for i, prefix := range []string{"<7>", "<6>", "<4>", "<3>"} {
			if !strings.HasPrefix(lines[i], prefix) || strings.Contains(lines[i], `"time":`) {
				t.Fatal(lines[i])
			}
		}
	}
}
