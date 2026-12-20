package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mio/config"
	"mio/dialer"
	"mio/logging"
	"mio/protocol/builtin"
	"mio/protocol/testclient"
	"mio/route"
	"mio/testutil"
)

type slowLog struct {
	started chan struct{}
	ctx     context.Context
}

func (s slowLog) LogValue() slog.Value {
	close(s.started)
	<-s.ctx.Done()
	return slog.StringValue("resumed")
}

func TestForwardWhileLoggerBlocked(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	cfg.Log.Output = filepath.Join(testutil.Dir(t), "mio.log")
	logger, err := logging.Open(cfg.Log, io.Discard, false)
	check(t, err)
	defer logger.Close()
	previous := slog.Default()
	slog.SetDefault(logger.Logger)
	defer slog.SetDefault(previous)
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan struct{})
	logger.Info("hold", "value", slowLog{started, ctx})
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("log worker did not start")
	}
	for range 4096 {
		logger.Info("fill")
	}
	c := connectTest(t, s, "snell6", nil, echo(t))
	exchange(t, c, bytes.Repeat([]byte("test"), 64<<10))
	c.Close()
	if ctx.Err() != nil {
		t.Fatal("relay waited for the blocked log worker")
	}
	cancel()
	check(t, s.Close())
	check(t, logger.Close())
	data, err := os.ReadFile(cfg.Log.Output)
	check(t, err)
	if !bytes.Contains(data, []byte("log records dropped")) {
		t.Fatal("missing overflow summary")
	}
}

func TestConnectionLog(t *testing.T) {
	for _, mode := range []string{"off", "error", "warn", "info", "debug"} {
		t.Run(mode, func(t *testing.T) {
			cfg, tc := fixture(t, "ss128")
			cfg.Log.Output = filepath.Join(testutil.Dir(t), "flows.log")
			cfg.Log.Level = mode
			cfg.Log.Format = "json"
			var console bytes.Buffer
			logger, err := logging.Open(cfg.Log, &console, false)
			check(t, err)
			defer logger.Close()
			previous := slog.Default()
			slog.SetDefault(logger.Logger)
			defer slog.SetDefault(previous)
			s, err := Start(cfg, builtin.Lookup)
			check(t, err)
			defer s.Close()
			dst := echo(t)
			c := connectTest(t, s, "ss128", tc, dst)
			for range 4 {
				exchange(t, c, []byte("not-for-logs"))
			}
			c.Close()
			in := cfg.Inbounds[0]
			server, err := os.ReadFile(in.ServerKeyFile)
			check(t, err)
			user, err := os.ReadFile(in.Users[0].Key)
			check(t, err)
			raw, err := net.Dial("udp", s.ports[loopback].pc.LocalAddr().String())
			check(t, err)
			defer raw.Close()
			udp := udpEcho(t)
			packet, err := testclient.Packet(raw, udp, "ss128", string(server)+":"+string(user), in.Method)
			check(t, err)
			defer packet.Close()
			check(t, raw.SetDeadline(time.Now().Add(3*time.Second)))
			for range 4 {
				_, err = packet.WriteTo([]byte("not-for-logs"), net.UDPAddrFromAddrPort(udp))
				check(t, err)
				_, _, err = packet.ReadFrom(make([]byte, 4096))
				check(t, err)
			}
			check(t, s.Close())
			check(t, logger.Close())
			if mode == "off" {
				if _, err = os.Stat(cfg.Log.Output); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("disabled logger created file", err)
				}
				return
			}
			rawLog, err := os.ReadFile(cfg.Log.Output)
			check(t, err)
			data := string(rawLog)
			if console.Len() != 0 || strings.Contains(data, "not-for-logs") || strings.Contains(data, string(user)) || strings.Contains(data, string(server)) {
				t.Fatal("unexpected log output")
			}

			if mode == "warn" || mode == "error" {
				if data != "" {
					t.Fatal(data)
				}
				return
			}
			if strings.Contains(data, raw.LocalAddr().String()) != (mode == "debug") {
				t.Fatal("wrong UDP source", data)
			}
			opens := map[string]string{}
			closes := map[string]bool{}
			for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
				var event struct {
					ID, Msg, Level, Network, Inbound, Rule, Destination, Outbound string
					User                                                          string
					Upload                                                        uint64 `json:"upload_bytes"`
					Download                                                      uint64 `json:"download_bytes"`
				}
				check(t, json.Unmarshal([]byte(line), &event))
				if mode != "debug" && event.Level == "DEBUG" {
					t.Fatal(data)
				}
				switch event.Msg {
				case "connection.open", "udp.peer_open":
					if event.ID == "" || event.User != "alice" || event.Inbound != "test" || event.Rule != "final" || event.Outbound != "direct" || opens[event.Network] != "" {
						t.Fatal(data)
					}
					if event.Network == "tcp" && event.Destination != dst.String() || event.Network == "udp" && event.Destination != udp.String() {
						t.Fatal(data)
					}
					opens[event.Network] = event.ID
				case "connection.closed":
					want := uint64(4 * len("not-for-logs"))
					if event.Upload != want || event.Download != want || event.ID != opens[event.Network] {
						t.Fatal(data)
					}
					closes[event.Network] = true
				}
			}
			if len(opens) != 2 || opens["tcp"] == opens["udp"] || (mode == "debug") != (len(closes) == 2) {
				t.Fatal(data)
			}
			for _, field := range []string{`"source"`, `"auth.authenticated"`, `"dial.connecting"`, `"route.selected"`, `"dial.connected"`, `"connection.closed"`} {
				if strings.Contains(data, field) != (mode == "debug") {
					t.Fatal(field, data)
				}
			}
		})
	}
}

func TestLogReload(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	cfg.Log.Level = "off"
	var output bytes.Buffer
	l, err := logging.Open(cfg.Log, &output, false)
	check(t, err)
	defer l.Close()
	previous := slog.Default()
	slog.SetDefault(l.Logger)
	defer slog.SetDefault(previous)
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()
	cfg.Log.Level = "debug"
	check(t, s.Reload(cfg))
	if !logging.DebugEnabled() {
		t.Fatal("debug did not activate")
	}
	bad := cfg
	bad.Log.Level = "off"
	bad.Log.Format = "json"
	if s.Reload(bad) == nil || !logging.DebugEnabled() {
		t.Fatal("failed reload changed logger")
	}
	bad = cfg
	bad.Log.Level = "off"
	bad.Route.Final = "unknown"
	if s.Reload(bad) == nil || !logging.DebugEnabled() {
		t.Fatal("invalid route changed logger")
	}
	c := connectTest(t, s, "snell6", nil, echo(t))
	exchange(t, c, []byte("hello"))
	cfg.Log.Level = "warn"
	check(t, s.Reload(cfg))
	exchange(t, c, []byte("after"))
	c.Close()
	cfg.Log.Level = "off"
	check(t, s.Reload(cfg))
	l.Error("should be silent")
	check(t, s.Close())
	check(t, l.Close())
	if data := output.String(); !strings.Contains(data, "[TCP] test user=alice --> ") || !strings.Contains(data, "[auth] authenticated user=alice") || strings.Contains(data, "[TCP] closed") || strings.Contains(data, "should be silent") {
		t.Fatal(data)
	}
}

func TestFailureVisibility(t *testing.T) {
	for _, level := range []string{"warn", "info", "debug"} {
		t.Run(level, func(t *testing.T) {
			cfg, _ := fixture(t, "snell6")
			cfg.Log.Level = level
			var output bytes.Buffer
			l, err := logging.Open(cfg.Log, &output, false)
			check(t, err)
			defer l.Close()
			previous := slog.Default()
			slog.SetDefault(l.Logger)
			defer slog.SetDefault(previous)
			s := &Server{ctx: t.Context()}
			q := route.Query{Network: "tcp", User: config.UserRef{ID: 42}, Domain: "sensitive.example", Port: 443}
			log := connectionLog{id: logging.NextID(), inbound: "main-1", started: time.Now()}
			out := dialer.Outcome{Decision: route.Decision{Action: "direct", Rule: "final"}, Stage: "dial", Attempts: 2}
			for range 3 {
				log.result(s, q, out, errors.New("https://secret?token=private"))
			}
			s.warnings.flush()
			out.Action = "reject"
			out.Rule = "rule[0]"
			log.result(s, q, out, dialer.ErrRejected)
			check(t, l.Close())
			data := output.String()
			if strings.Contains(data, "private") || strings.Count(data, "failed") != 1 || !strings.Contains(data, "suppressed=2") || !strings.Contains(data, "attempts=2") {
				t.Fatal(data)
			}
			for _, field := range []string{"user=42", "sensitive.example", "match rule[0] reject", "using direct"} {
				if strings.Contains(data, field) != (level != "warn") {
					t.Fatal(data)
				}
			}
		})
	}
}

func TestIndependentConnectionTotals(t *testing.T) {
	cfg, _ := fixture(t, "snell6")
	cfg.Log.Level = "debug"
	cfg.Log.Format = "json"
	var buf bytes.Buffer
	logger, err := logging.Open(cfg.Log, &buf, false)
	check(t, err)
	defer logger.Close()
	previous := slog.Default()
	slog.SetDefault(logger.Logger)
	defer slog.SetDefault(previous)
	s, err := Start(cfg, builtin.Lookup)
	check(t, err)
	defer s.Close()
	dst := echo(t)
	first := connectTest(t, s, "snell6", nil, dst)
	second := connectTest(t, s, "snell6", nil, dst)
	exchange(t, first, bytes.Repeat([]byte("x"), 123))
	exchange(t, second, bytes.Repeat([]byte("z"), 789))
	exchange(t, first, bytes.Repeat([]byte("y"), 256))
	first.Close()
	second.Close()
	check(t, s.Close())
	check(t, logger.Close())
	closed := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var record struct {
			ID, Msg string
			Up      int `json:"upload_bytes"`
			Down    int `json:"download_bytes"`
		}
		check(t, json.Unmarshal([]byte(line), &record))
		if record.Msg != "connection.closed" {
			continue
		}
		if record.Up != record.Down || closed[record.ID] != 0 || record.Up != 379 && record.Up != 789 {
			t.Fatal(line)
		}
		closed[record.ID] = record.Up
	}
	var total int
	for _, up := range closed {
		total += up
	}
	if len(closed) != 2 || total != 1168 {
		t.Fatal(closed)
	}
}

func BenchmarkConnectionLog(b *testing.B) {
	for _, level := range []string{"off", "warn", "info", "debug"} {
		b.Run(level, func(b *testing.B) {
			cfg, _ := fixture(b, "snell6")
			cfg.Log.Level = level
			logger, err := logging.Open(cfg.Log, io.Discard, false)
			if err != nil {
				b.Fatal(err)
			}
			defer logger.Close()
			previous := slog.Default()
			slog.SetDefault(logger.Logger)
			defer slog.SetDefault(previous)
			s := &Server{ctx: b.Context()}
			q := route.Query{Inbound: "test", Protocol: "snell", Network: "tcp", IP: netip.MustParseAddr("192.0.2.1"), Port: 443, User: config.UserRef{ID: 7}}
			out := dialer.Outcome{Decision: route.Decision{Action: "direct", Rule: "final"}}
			b.ReportAllocs()
			for b.Loop() {
				log := connectionLog{id: logging.NextID(), inbound: "test", started: time.Now()}
				log.result(s, q, out, nil)
				log.closed("tcp", 100, 200, "eof")
			}
		})
	}
}
