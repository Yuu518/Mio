package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mio/adapter/metrics"
)

type worker struct {
	settings
	cpus     int
	progress atomic.Uint64
	sampler  metrics.Sampler
	timing   *setupLog
}

func readFields(file string, keys ...string) map[string]uint64 {
	values := map[string]uint64{}
	data, _ := os.ReadFile(file)
	for _, line := range strings.Split(string(data), "\n") {
		for _, key := range keys {
			if strings.HasPrefix(line, key+":") {
				fields := strings.Fields(line)
				if len(fields) > 1 {
					values[key], _ = strconv.ParseUint(fields[1], 10, 64)
				}
			}
		}
	}
	return values
}

func retransmits() uint64 {
	data, _ := os.ReadFile("/proc/net/snmp")
	var index int
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Tcp:") {
			continue
		}
		fields := strings.Fields(line)
		if index > 0 && index < len(fields) {
			v, _ := strconv.ParseUint(fields[index], 10, 64)
			return v
		}
		for i, key := range fields {
			if key == "RetransSegs" {
				index = i
			}
		}
	}
	return 0
}

var processCPU = func() float64 { return 0 }

func (w *worker) sample(ctx context.Context) map[string]any {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	v := map[string]any{"procs": runtime.GOMAXPROCS(0), "go": runtime.NumGoroutine(), "heap": m.HeapAlloc, "allocated": m.TotalAlloc, "gc": m.NumGC, "pauseNs": m.PauseTotalNs, "payload": w.progress.Load()}
	if runtime.GOOS == "linux" {
		v["cpuSeconds"] = processCPU()
		devices, _ := os.ReadFile("/proc/net/dev")
		var rx, tx uint64
		for _, line := range strings.Split(string(devices), "\n") {
			name, data, ok := strings.Cut(line, ":")
			fields := strings.Fields(data)
			if !ok || strings.TrimSpace(name) == "lo" || len(fields) < 12 {
				continue
			}
			in, _ := strconv.ParseUint(fields[3], 10, 64)
			out, _ := strconv.ParseUint(fields[11], 10, 64)
			rx += in
			tx += out
		}
		v["rxDrops"], v["txDrops"] = rx, tx
		v["rss"] = readFields("/proc/self/status", "VmRSS")["VmRSS"] * 1024
		v["written"] = readFields("/proc/self/io", "write_bytes")["write_bytes"]
		v["retrans"] = retransmits()
		if fds, err := os.ReadDir("/proc/self/fd"); err == nil {
			v["fd"] = len(fds)
		}
	}
	if stat := w.sampler.Read(ctx, "."); stat != nil {
		v["hostCPU"] = stat.CPU
		v["rxBps"] = stat.Network.In
		v["txBps"] = stat.Network.Out
	}
	return v
}

func (w *worker) panel(ctx context.Context) (map[string]any, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, err
	}
	name := "recovery"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	ctx, cancel := context.WithTimeout(ctx, 70*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(filepath.Dir(path), name), "-test.run=^(TestOfflineBillingRecovery|TestSnapshotRetryWhenPanelOffline|TestRepeatedSessionDrain)$", "-test.v", "-test.timeout=60s")
	out, err := cmd.CombinedOutput()
	if !strings.Contains(string(out), "--- PASS: TestOfflineBillingRecovery") || !strings.Contains(string(out), "--- PASS: TestSnapshotRetryWhenPanelOffline") || !strings.Contains(string(out), "--- PASS: TestRepeatedSessionDrain") {
		err = errors.Join(err, errors.New("missing recovery tests"))
	}
	return map[string]any{"tests": string(out)}, err
}

func (w *worker) network(ctx context.Context, server bool) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	args := []string{"-c", w.B.String(), "-B", w.A.String(), "-p", "31823", "-P", "8", "-t", "15", "--bidir", "-J"}
	if server {
		args = []string{"-s", "-1", "-B", w.B.String(), "-p", "31823", "-J"}
	}
	cmd := exec.CommandContext(ctx, "iperf3", args...)
	out, err := cmd.CombinedOutput()
	return map[string]any{"iperf3": string(out)}, err
}

func (w *worker) execute(ctx context.Context, cmd command, p stage, dir string, stop *shutdown) (message, error) {
	r := message{Kind: "done", Name: cmd.Name}
	switch cmd.Op {
	case "panel":
		values, err := w.panel(ctx)
		r.Values = values
		return r, err
	case "iperf-server", "iperf-client":
		values, err := w.network(ctx, cmd.Op == "iperf-server")
		r.Values = values
		return r, err
	case "load":
		if p.Name == "" {
			return r, errors.New("unknown stage")
		}
		w.progress.Store(0)
		val, err := w.load(ctx, p, cmd.Cert, &w.progress)
		r.Result = &val
		return r, err
	case "start":
		if p.Name == "" || *stop != nil {
			return r, errors.New("invalid start")
		}
		if p.Procs > w.cpus {
			return r, errors.New("insufficient CPUs")
		}
		runtime.GOMAXPROCS(w.cpus)
		if p.Procs > 0 {
			runtime.GOMAXPROCS(p.Procs)
		}
		folder := filepath.Join(dir, p.Name)
		if err := os.Mkdir(folder, 0700); err != nil {
			return r, err
		}
		if p.Direction == "hold" {
			w.timing = &setupLog{samples: make([]setupSpan, 0, p.Connections)}
		}
		fn, cert, err := w.serve(ctx, folder, p, w.timing)
		if err == nil {
			*stop = fn
			r.Cert = cert
		} else {
			w.timing = nil
		}
		return r, err
	case "stop":
		if *stop == nil {
			return r, errors.New("server not running")
		}
		var timing *setupTiming
		if w.timing != nil {
			timing = w.timing.summary()
			w.timing = nil
		}
		data, err := (*stop)()
		*stop = nil
		r.Result = &result{Traffic: data, Setup: timing}
		runtime.GOMAXPROCS(w.cpus)
		runtime.GC()
		r.Values = w.sample(ctx)
		return r, err
	}
	return r, errors.New("invalid command")
}

func TestMioAgent(t *testing.T) {
	if os.Getenv("MIO_BENCH_AGENT") != "1" {
		t.Skip("requires controller")
	}
	var w worker
	in := json.NewDecoder(bufio.NewReader(os.Stdin))
	if err := in.Decode(&w.settings); err != nil {
		t.Fatal(err)
	}
	if err := w.validate(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	w.cpus = runtime.GOMAXPROCS(0)
	var stop shutdown
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Minute)
	defer cancel()
	input := make(chan command)
	go func() {
		defer cancel()
		defer close(input)
		for {
			var req command
			if err := in.Decode(&req); err != nil {
				return
			}
			select {
			case input <- req:
			case <-ctx.Done():
				return
			}
		}
	}()
	var lock sync.Mutex
	emit := func(m message) {
		lock.Lock()
		defer lock.Unlock()
		if err := json.NewEncoder(os.Stdout).Encode(m); err != nil {
			cancel()
		}
	}
	plans := map[string]stage{}
	for _, p := range plan(w.Smoke) {
		plans[p.Name] = p
	}
	iperf, _ := exec.LookPath("iperf3")
	info := map[string]any{"cpus": w.cpus, "os": runtime.GOOS, "arch": runtime.GOARCH, "version": runtime.Version(), "iperf3": iperf != ""}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		var ips []string
		for _, a := range addrs {
			if ip, _, err := net.ParseCIDR(a.String()); err == nil && ip.To4() != nil && (ip.IsPrivate() || ip.IsLoopback()) {
				ips = append(ips, ip.String())
			}
		}
		info["addresses"] = strings.Join(ips, ",")
	}
	emit(message{Kind: "ready", Values: info})
	current := atomic.Value{}
	current.Store("")
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				emit(message{Kind: "sample", Name: current.Load().(string), Values: w.sample(ctx)})
			}
		}
	}()
loop:
	for {
		var req command
		select {
		case <-ctx.Done():
			break loop
		case next, ok := <-input:
			if !ok {
				break loop
			}
			req = next
		}
		if req.Op == "quit" || ctx.Err() != nil {
			break
		}
		current.Store(req.Name)
		r, err := w.execute(ctx, req, plans[req.Name], dir, &stop)
		if err != nil {
			r.Error = fmt.Sprint(err)
		}
		emit(r)
		if req.Op != "start" {
			current.Store("")
		}
	}
	cancel()
	<-done
}
