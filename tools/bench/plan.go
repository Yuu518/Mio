package main

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"time"
)

const (
	users       = 20
	servicePort = 31821
	targetPort  = 31822
	block       = 1 << 20
)

type stage struct {
	Name        string
	Protocol    string
	Direction   string
	Connections int
	Procs       int
	Duration    time.Duration
	Checkpoint  time.Duration
}

func plan(smoke bool) []stage {
	var tests []stage
	add := func(name, kind, dir string, n, p, seconds int, interval time.Duration) {
		d := time.Duration(seconds) * time.Second
		if smoke {
			d = 300 * time.Millisecond
			if name != "hold-1" {
				n = min(n, users)
			}
		}
		tests = append(tests, stage{name, kind, dir, n, p, d, interval})
	}
	for _, kind := range []string{"direct", "relay", "snell6", "ss128", "vless", "vmess", "trojan", "hysteria2"} {
		for _, dir := range []string{"up", "down"} {
			add(kind+"-"+dir, kind, dir, users, 0, 45, 5*time.Second)
		}
	}
	for _, dir := range []string{"up", "down"} {
		add("single-"+dir, "snell6", dir, 1, 0, 30, 5*time.Second)
	}
	for _, p := range []int{2, 4, 8, 16} {
		add(fmt.Sprintf("procs-%d", p), "snell6", "down", users, p, 40, 5*time.Second)
	}
	for i := 1; i <= 3; i++ {
		modes := []string{"deferred", "default"}
		if i%2 == 0 {
			modes[0], modes[1] = modes[1], modes[0]
		}
		for _, mode := range modes {
			interval := 5 * time.Second
			if mode == "deferred" {
				interval = time.Hour
			}
			add(fmt.Sprintf("db-%s-%d", mode, i), "snell6", "down", users, 0, 60, interval)
		}
	}
	add("db-pressure", "snell6", "down", users, 0, 60, 100*time.Millisecond)
	add("udp-ss128", "ss128", "udp", users, 0, 60, 5*time.Second)
	for i := 1; i <= 3; i++ {
		add(fmt.Sprintf("hold-%d", i), "snell6", "hold", 2000, 0, 20, 5*time.Second)
	}
	return tests
}

type settings struct {
	A, B  netip.Addr
	Seed  []byte
	Smoke bool
}

func (s settings) validate() error {
	if len(s.Seed) != 32 {
		return errors.New("invalid run key")
	}
	for _, ip := range []netip.Addr{s.A, s.B} {
		if !ip.Is4() || !(s.Smoke && ip.IsLoopback() || !s.Smoke && ip.IsPrivate()) {
			return errors.New("use two private IPv4 addresses, loopback only in smoke mode")
		}
	}
	if !s.Smoke && s.A == s.B {
		return errors.New("identical addresses")
	}
	return nil
}

func (s settings) server() netip.AddrPort { return netip.AddrPortFrom(s.B, servicePort) }
func (s settings) target() netip.AddrPort { return netip.AddrPortFrom(s.A, targetPort) }

var sshName = regexp.MustCompile(`^([a-zA-Z0-9_][a-zA-Z0-9_.-]*@)?[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

type command struct {
	Op   string
	Name string
	Cert []byte
}

type usage struct{ Up, Down uint64 }
type totals [users]usage

func (t totals) sum() usage {
	var s usage
	for _, u := range t {
		s.Up += u.Up
		s.Down += u.Down
	}
	return s
}

type result struct {
	Seconds        float64
	Gbps           float64
	Connected      int
	P99MS          float64
	Sent, Received uint64
	Traffic        totals
	Setup          *setupTiming `json:",omitempty"`
	Echo           *echoTiming  `json:",omitempty"`
}

type echoTiming struct {
	Samples                                              uint64
	ToMioUS, ToTargetUS, FromTargetUS, FromMioUS, MeanUS float64
	P99UpperUS                                           int
}

type setupTiming struct {
	Count                          int
	P99MS, TCPMS, WriteMS, ReplyMS float64
	BatchP99MS                     []float64
	GCMS, MaxCycleMS               float64
	Tail, TailGC                   int
	Truncated                      bool `json:",omitempty"`
}

type message struct {
	Kind   string
	Name   string
	Error  string         `json:",omitempty"`
	Cert   []byte         `json:",omitempty"`
	Result *result        `json:",omitempty"`
	Values map[string]any `json:",omitempty"`
}

func accountingStage(t stage) bool { return t.Protocol != "direct" && t.Protocol != "relay" }
