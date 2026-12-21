package option

import "fmt"

type Limits struct {
	Connections int `yaml:"max-connections"`
	UDP         int `yaml:"max-udp-sessions"`
	UDPPerIP    int `yaml:"max-udp-sessions-per-ip"`
	Streams     int `yaml:"max-streams"`
	Users       int `yaml:"max-users-per-node"`
	Handshakes  int `yaml:"-"`
	Buffers     struct {
		TCP   Size
		Idle  Size
		Queue Size
	} `yaml:"-"`
}

func (l *Limits) prepare() error {
	for _, limit := range []struct {
		name  string
		value int
	}{
		{"max-connections", l.Connections}, {"max-udp-sessions", l.UDP}, {"max-udp-sessions-per-ip", l.UDPPerIP},
		{"max-streams", l.Streams}, {"max-users-per-node", l.Users},
	} {
		if limit.value < 1 || limit.value > 1000000 {
			return fmt.Errorf("limits.%s: expected 1..1000000", limit.name)
		}
	}
	const mib = 1 << 20
	roundUp := func(size, unit Size) Size {
		return (size + unit - 1) / unit * unit
	}
	l.Handshakes = min(512, max(32, (l.Connections+255)/256*16))
	streams := Size(l.Streams)
	reserve := streams * (16 << 10)
	extra := max(streams*(8<<10), min(32*mib, streams*(240<<10)))
	l.Buffers.TCP = min(16<<30, roundUp(reserve+extra, 4*mib))
	l.Buffers.Idle = min(64*mib, max(2*mib, l.Buffers.TCP/6))
	l.Buffers.Queue = min(128*mib, max(2*mib, roundUp(Size(l.UDP)*(8<<10), mib)))
	return nil
}
