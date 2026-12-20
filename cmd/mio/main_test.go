package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"mio/config"
	"mio/testutil"
)

func TestHelpAndVersion(t *testing.T) {
	if args := os.Getenv("MIO_TEST_CLI"); args != "" {
		os.Args = append([]string{"mio"}, strings.Fields(args)...)
		main()
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := testutil.Dir(t)
	invoke := func(args string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestHelpAndVersion$")
		cmd.Env = append(os.Environ(), "MIO_TEST_CLI="+args)
		cmd.Dir = dir
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil || stderr.Len() != 0 {
			t.Fatal(args, err, stderr.String())
		}
		return string(out)
	}
	version := invoke("--version")
	for _, args := range []string{"-v", "check -v", "run --version", "-D missing -v"} {
		if got := invoke(args); got != version {
			t.Fatalf("%s: got %q, want %q", args, got, version)
		}
	}
	for _, args := range []string{"-h", "--help", "check -h", "run --help", "-D missing run -h"} {
		help := invoke(args)
		header, _, _ := strings.Cut(help, "\n")
		if !strings.HasPrefix(header, "Mio ") || len(strings.Fields(header)) != 2 || version != header+"\n" {
			t.Fatal(args, header, version)
		}
		for _, want := range []string{
			"Usage:", "Commands:", "  check ", "  run ",
			"Options:", "-D <directory>", "-c <file>", "config.yaml", "-state-dir <directory>", "-systemd", "-v, --version", "-h, --help",
			"Examples:", "mio check", "mio run",
		} {
			if !strings.Contains(help, want) {
				t.Fatalf("%s: missing %q in %s", args, want, help)
			}
		}
	}
}

func TestInvalidCommand(t *testing.T) {
	for _, args := range [][]string{
		nil, {"unknown"}, {"-unknown"}, {"run", "-unknown"}, {"check", "-c"},
		{"-v", "unknown"}, {"run", "--version", "extra"}, {"--version=false"},
	} {
		if err := execute(args); err == nil || !strings.Contains(err.Error(), "mio -h") {
			t.Fatal(args, err)
		}
	}
}

func TestCheckDoesNotStartService(t *testing.T) {
	dir := testutil.Dir(t)
	file := filepath.Join(dir, "config.yaml")
	data, err := os.ReadFile("../../configs/dns.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = execute([]string{"check", "-c", file}); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dir, "state.db")); !os.IsNotExist(err) {
		t.Fatal("check created state")
	}
	if err = execute([]string{"run", "-c", file, "unknown"}); err == nil {
		t.Fatal("invalid arguments accepted")
	}
}

func TestWorkingDirectory(t *testing.T) {
	parent := testutil.Dir(t)
	work := filepath.Join(parent, "mio node")
	for _, name := range []string{"conf", "secrets"} {
		if err := os.MkdirAll(filepath.Join(work, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	data := []byte("inbounds: [{name: demo, type: snell, version: 6, auth: per-user-psk, listen: '127.0.0.1', port: 8388, users: [{name: alice, psk-file: secrets/user}]}]\n")
	for name, content := range map[string][]byte{"config.yaml": data, "conf/server.yaml": data, "secrets/user": []byte("test-local-key-123456")} {
		if err := os.WriteFile(filepath.Join(work, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"check", "-D", work},
		{"-D", "mio node", "check", "-c", "conf/server.yaml", "-state-dir", "state"},
		{"check", "-D", work, "-c", filepath.Join(work, "conf", "server.yaml")},
	} {
		t.Chdir(parent)
		if err := execute(args); err != nil {
			t.Fatal(args, err)
		}
		if dir, err := os.Getwd(); err != nil || dir != work {
			t.Fatal(dir, err)
		}
	}
	t.Chdir(parent)
	if err := execute([]string{"check", "-c", filepath.Join(work, "conf", "server.yaml")}); err == nil {
		t.Fatal("unselected working directory influenced lookup")
	}
	if err := execute([]string{"check", "-D", "missing"}); err == nil {
		t.Fatal("missing working directory accepted")
	}
	for _, path := range []string{"missing", "mio node/state", "mio node/state.db", "mio node/conf/state.db"} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("check created", path)
		}
	}
}

func TestServicePaths(t *testing.T) {
	dir := testutil.Dir(t)
	state := filepath.Join(dir, "data")
	path := filepath.Join(dir, "config.yaml")
	write := func(cache string) {
		t.Helper()
		data := "state: {path: '" + cache + "'}\npanels: [{type: xboard, name: main, api: {version: 2, token-file: secrets/key, url: https://example.org}, machine-id: 1, permissions: {ports: [9443], protocols: [snell]}}]\n"
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, cache := range []string{"state.db", filepath.Join(state, "state.db")} {
		write(cache)
		c, err := config.LoadWithStateDir(path, state)
		if err != nil || c.State.Path != filepath.Join(state, "state.db") || c.Panels[0].TokenFile != filepath.Join(dir, "secrets", "key") {
			t.Fatal(c.State.Path, err)
		}
	}
	for _, cache := range []string{"../other.db", ".", filepath.Join(dir, "outside.db")} {
		write(cache)
		if _, err := config.LoadWithStateDir(path, state); err == nil {
			t.Fatal("accepted", cache)
		}
	}
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" {
		if err := os.Symlink(dir, filepath.Join(state, "link")); err != nil {
			t.Fatal(err)
		}
		write("link/cache.db")
		if _, err := config.LoadWithStateDir(path, state); err == nil {
			t.Fatal("cache symlink accepted")
		}
	}
	write("state.db")
	c, err := config.Load(path)
	if err != nil || c.State.Path != filepath.Join(dir, "state.db") {
		t.Fatal(c.State.Path, err)
	}
}

func TestCachePathFromYAML(t *testing.T) {
	dir := testutil.Dir(t)
	t.Chdir(dir)
	file := filepath.Join(dir, "config.yaml")
	write := func(path string) {
		t.Helper()
		raw := "state: {path: '" + path + "'}\ndns: {servers: ['udp://127.0.0.1:53'], listener: {enabled: true}}\n"
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"data/state.db", "custom/cache/node.db", filepath.Join(dir, "other", "state.db")} {
		write(path)
		if err := execute([]string{"check", "-D", "."}); err != nil {
			t.Fatal(path, err)
		}
		c, err := config.LoadWithDirs("config.yaml", dir, "")
		want, pathErr := filepath.Abs(path)
		if err != nil || pathErr != nil || c.State.Path != want {
			t.Fatal("incorrect cache path", path, c.State.Path, err, pathErr)
		}
		if _, err := os.Stat(filepath.Dir(want)); !os.IsNotExist(err) {
			t.Fatal("check created cache directory", want)
		}
	}
	write(".")
	if err := execute([]string{"check", "-D", "."}); err == nil {
		t.Fatal("directory accepted as a database")
	}
	if runtime.GOOS == "linux" {
		if err := os.Symlink(dir, "link"); err != nil {
			t.Fatal(err)
		}
		write("link/nested/state.db")
		if err := execute([]string{"check", "-D", "."}); err == nil {
			t.Fatal("cache parent symlink accepted")
		}
	}
}

func TestServiceNotifications(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux notifications")
	}
	dir := testutil.Dir(t)
	socket := "@mio-test-" + strconv.Itoa(os.Getpid())
	conn, err := net.ListenPacket("unixgram", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	t.Setenv("NOTIFY_SOCKET", socket)
	t.Setenv("WATCHDOG_PID", "0")
	t.Setenv("WATCHDOG_USEC", "50000")
	if m, err := systemd(); err != nil || m.interval != 0 {
		t.Fatal(m, err)
	}
	t.Setenv("WATCHDOG_PID", strconv.Itoa(os.Getpid()))
	m, err := systemd()
	if err != nil || m.interval != 25*time.Millisecond {
		t.Fatal(m, err)
	}
	file := filepath.Join(dir, "config.yaml")
	data := "dns:\n  listener: {enabled: true, listen: '127.0.0.1:0', network: [udp]}\n  servers: [udp://127.0.0.1:53]\n"
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	load := func() (config.Config, error) { return config.Load(file) }
	c, err := load()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, file, c, load, m) }()
	for _, want := range []string{"READY=1", "WATCHDOG=1", "STOPPING=1"} {
		if want == "STOPPING=1" {
			cancel()
		}
		data := make([]byte, 256)
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			n, _, err := conn.ReadFrom(data)
			if err != nil {
				select {
				case e := <-done:
					t.Fatal(want, e)
				default:
					t.Fatal(want, err)
				}
			}
			got, _, _ := strings.Cut(string(data[:n]), "\n")
			if want == "STOPPING=1" && got == "WATCHDOG=1" {
				continue
			}
			if got != want {
				t.Fatal(want, got)
			}
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestJournalPriorities(t *testing.T) {
	for level, priority := range map[string]string{"ERROR": "<3>", "WARN": "<4>", "INFO": "<6>", "DEBUG": "<7>"} {
		var out bytes.Buffer
		for _, line := range []string{level + " test\n", "level=" + level + " msg=test\n", `{"level":"` + level + `","msg":"test"}` + "\n"} {
			out.Reset()
			n, err := (journalWriter{&out}).Write([]byte(line))
			if err != nil || n != len(line) || out.String() != priority+line {
				t.Fatal(n, err, out.String())
			}
		}
	}
}
