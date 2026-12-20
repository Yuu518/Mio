package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mio/accounting"
	"mio/app"
	"mio/testutil"
)

const mixedSS = 16

type loopTraffic struct {
	UDP result
	TCP *result `json:",omitempty"`
}

type loopStats struct {
	Mode                         string
	Split                        bool `json:",omitempty"`
	Window                       int  `json:",omitempty"`
	PPSPerUser                   int  `json:",omitempty"`
	Load                         loopTraffic
	Allocated, Objects, PausedNS uint64
	Collections                  uint32
	CPUSeconds                   float64
	BytesPerEcho, ObjectsPerEcho float64 `json:",omitempty"`
	PeakRSSKiB                   uint64
	Verified                     bool
}

func (s settings) snellLoopback() settings {
	s.B = netip.MustParseAddr("127.0.0.2")
	return s
}

func splitUDP(ctx context.Context) (result, error) {
	exe, err := os.Executable()
	if err != nil {
		return result{}, err
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestLoopbackLoad$")
	cmd.Env = append(os.Environ(), "MIO_LOOP_CLIENT=udp")
	out, err := cmd.Output()
	if err != nil {
		return result{}, fmt.Errorf("UDP process: %w %s", err, out)
	}
	var val result
	err = json.NewDecoder(bytes.NewReader(out)).Decode(&val)
	return val, err
}

func (s settings) mixedLoad(ctx context.Context, p stage, interval time.Duration, opts echoOptions) (loopTraffic, error) {
	var load loopTraffic
	stop, err := listen(ctx, s.target(), s.B, func(_ context.Context, c net.Conn) { s.respond(c) })
	if err != nil {
		return load, err
	}
	defer stop()
	var conns [users]stream
	var dirs [users]string
	var spans [users]setupSpan
	var wg sync.WaitGroup
	for i := range conns {
		wg.Go(func() {
			client, flow := s, p
			if i >= mixedSS {
				client, flow.Protocol = s.snellLoopback(), "snell6"
			}
			flow.Direction = "up"
			if i%2 != 0 {
				flow.Direction = "down"
			}
			dirs[i] = flow.Direction
			conns[i] = client.connect(ctx, flow, nil, i+1, &spans[i])
		})
	}
	wg.Wait()
	var setupErr error
	for _, c := range conns {
		if c.err != nil {
			setupErr = errors.Join(setupErr, c.err)
		} else {
			defer c.close()
		}
	}
	if setupErr != nil {
		return load, setupErr
	}
	var progress atomic.Uint64
	traffic, finish := context.WithCancel(ctx)
	defer finish()
	start := time.Now()
	for i := range conns {
		wg.Go(func() {
			conns[i].err = conns[i].exchange(traffic, dirs[i], start.Add(p.Duration+10*time.Second), &progress, interval)
		})
	}
	if os.Getenv("MIO_LOOP_SPLIT") == "1" {
		load.UDP, err = splitUDP(ctx)
	} else {
		load.UDP, err = s.echoUDP(ctx, p, new(atomic.Uint64), opts)
	}
	finish()
	wg.Wait()
	tcp := &result{Connected: users, Seconds: time.Since(start).Seconds(), Setup: measureSetup(spans[:])}
	tcp.P99MS = tcp.Setup.P99MS
	tcp.Gbps = float64(progress.Load()) * 8e-9 / tcp.Seconds
	load.TCP = tcp
	for i, c := range conns {
		if c.err != nil && !(c.err == context.Canceled && ctx.Err() == nil) {
			return load, c.err
		}
		if c.traffic.Up < block && c.traffic.Down < block {
			return load, fmt.Errorf("idle stream %d", i+1)
		}
		tcp.Traffic[i] = c.traffic
	}
	return load, err
}

type loopLedger struct {
	ss, snell totals
}

func (s settings) loopServer(t *testing.T, ctx context.Context, p stage) func() (loopLedger, error) {
	t.Helper()
	if p.Connections == users {
		stop, _, err := s.serve(ctx, testutil.Dir(t), p, nil)
		if err != nil {
			t.Fatal(err)
		}
		return func() (loopLedger, error) {
			traffic, err := stop()
			return loopLedger{ss: traffic}, err
		}
	}
	cfg, _, err := s.config(testutil.Dir(t), p)
	if err != nil {
		t.Fatal(err)
	}
	p.Protocol = "snell6"
	second, _, err := s.snellLoopback().config(testutil.Dir(t), p)
	if err != nil {
		t.Fatal(err)
	}
	snell := second.Inbounds[0]
	snell.Name = "snell"
	snell.Users = snell.Users[mixedSS:]
	cfg.Inbounds = append(cfg.Inbounds, snell)
	srv, err := app.StartContext(ctx, cfg, echoLookup)
	if err != nil {
		t.Fatal(err)
	}
	return func() (loopLedger, error) {
		var got loopLedger
		if err := srv.Close(); err != nil {
			return got, err
		}
		select {
		case err := <-srv.Errors():
			if err != nil {
				return got, err
			}
		default:
		}
		db, err := accounting.Open(cfg.State.Path, time.Hour, nil)
		if err != nil {
			return got, err
		}
		for name, traffic := range map[string]*totals{"lab": &got.ss, "snell": &got.snell} {
			for i := range traffic {
				traffic[i].Up, traffic[i].Down, err = db.Usage(name, cfg.Inbounds[0].Users[i].ID)
				if err != nil {
					return got, errors.Join(err, db.Close())
				}
			}
		}
		return got, db.Close()
	}
}

func (l loopTraffic) expected() loopLedger {
	want := loopLedger{ss: l.UDP.Traffic}
	if l.TCP != nil {
		for i, u := range l.TCP.Traffic {
			if i < mixedSS {
				want.ss[i].Up += u.Up
				want.ss[i].Down += u.Down
			} else {
				want.snell[i] = u
			}
		}
	}
	return want
}

func TestLoopbackLoad(t *testing.T) {
	mode := os.Getenv("MIO_LOOP_LOAD")
	if mode == "" {
		t.Skip("requires isolated loopback ports")
	}
	duration, err := time.ParseDuration(os.Getenv("MIO_LOOP_TIME"))
	if err != nil || duration < time.Second || duration > 90*time.Second {
		t.Fatal("invalid loopback test settings")
	}
	ctx, cancel := context.WithTimeout(t.Context(), duration+30*time.Second)
	defer cancel()
	p := stage{"udp-ss128", "ss128", "udp", users, 0, duration, 5 * time.Second}
	s := localSettings()
	var interval time.Duration
	var opts echoOptions
	if value := os.Getenv("MIO_LOOP_PACKETS"); value != "" {
		opts.limit, err = strconv.ParseUint(value, 10, 32)
		if mode != "udp" || err != nil || opts.limit == 0 {
			t.Fatal("expected a positive packet count per user in UDP mode")
		}
	}
	if value := os.Getenv("MIO_LOOP_PPS"); value != "" {
		opts.pps, err = strconv.Atoi(value)
		if mode == "udp" || os.Getenv("MIO_LOOP_WINDOW") != "" || err != nil || opts.pps < 1 || opts.pps > 100 || duration%time.Second != 0 {
			t.Fatal("expected 1 to 100 packets per second in mixed mode with whole seconds and no window override")
		}
	}
	switch mode {
	case "udp":
	case "mixed", "mixed-paced", "mixed-10g":
		p.Connections = mixedSS
		opts.window = 1
		if opts.pps > 0 {
			opts.window = 32
		} else if value := os.Getenv("MIO_LOOP_WINDOW"); value != "" {
			opts.window, err = strconv.Atoi(value)
			if err != nil || opts.window < 1 || opts.window > 4 {
				t.Fatal("expected 1 to 4 outstanding UDP requests per user")
			}
		}
		if mode == "mixed-paced" {
			interval = block * 8 * time.Second / 50_000_000
		} else if mode == "mixed-10g" {
			interval = block * 8 * time.Second / 500_000_000
		}
	default:
		t.Fatal("invalid loopback mode")
	}
	if os.Getenv("MIO_LOOP_CLIENT") == "udp" && mode != "udp" {
		val, err := s.echoUDP(ctx, p, new(atomic.Uint64), opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(val); err != nil {
			t.Fatal(err)
		}
		return
	}
	if os.Getenv("MIO_LOOP_CLIENT") == "1" {
		var val loopTraffic
		if mode != "udp" {
			val, err = s.mixedLoad(ctx, p, interval, opts)
		} else {
			val.UDP, err = s.echoUDP(ctx, p, new(atomic.Uint64), opts)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(val); err != nil {
			t.Fatal(err)
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestLoopbackLoad$")
	cmd.Env = append(os.Environ(), "MIO_LOOP_CLIENT=1")
	stop := s.loopServer(t, ctx, p)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	cpu := processCPU()
	out, runErr := cmd.Output()
	cpu = processCPU() - cpu
	runtime.ReadMemStats(&after)
	ledger, err := stop()
	if runErr != nil || err != nil {
		t.Fatal(runErr, err, string(out))
	}
	v := loopStats{Mode: mode, Split: mode != "udp" && os.Getenv("MIO_LOOP_SPLIT") == "1", Window: opts.window, PPSPerUser: opts.pps}
	if err := json.NewDecoder(bytes.NewReader(out)).Decode(&v.Load); err != nil {
		t.Fatal(err, string(out))
	}
	v.Allocated = after.TotalAlloc - before.TotalAlloc
	v.Objects = after.Mallocs - before.Mallocs
	v.Collections = after.NumGC - before.NumGC
	v.PausedNS = after.PauseTotalNs - before.PauseTotalNs
	v.CPUSeconds = cpu
	v.PeakRSSKiB = readFields("/proc/self/status", "VmHWM")["VmHWM"]
	udp := v.Load.UDP
	if udp.Received == 0 {
		t.Fatal("no UDP responses")
	}
	if opts.limit > 0 && udp.Sent != opts.limit*users {
		t.Fatal("UDP packet target not reached within test duration")
	}
	if opts.pps > 0 && udp.Sent != uint64(opts.pps*mixedSS)*uint64(duration/time.Second) {
		t.Fatal("paced UDP packet count mismatch")
	}
	if mode == "udp" {
		v.BytesPerEcho = float64(v.Allocated) / float64(udp.Received)
		v.ObjectsPerEcho = float64(v.Objects) / float64(udp.Received)
	}
	v.Verified = ledger == v.Load.expected()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println(string(data))
	if !v.Verified || udp.Connected != p.Connections || udp.Sent != udp.Received || (mode != "udp" && (v.Load.TCP == nil || v.Load.TCP.Connected != users || udp.Echo == nil || udp.Echo.Samples != udp.Received)) {
		t.Fatal("check loopback connections, echo loss and per-user accounting")
	}
	if value := os.Getenv("MIO_UDP_BUDGET"); mode == "udp" && value != "" {
		limit, err := strconv.Atoi(value)
		if err != nil || v.BytesPerEcho > float64(limit) {
			t.Fatalf("allocated %.1f B/echo over budget %s", v.BytesPerEcho, value)
		}
	}
}
