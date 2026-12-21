package option

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

func Rate(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	for suffix, scale := range map[string]int64{"Kbps": 125, "Mbps": 125000, "Gbps": 125000000} {
		if v, ok := strings.CutSuffix(s, suffix); ok {
			n, err := strconv.ParseInt(v, 10, 32)
			if err == nil && n > 0 {
				return n * scale, nil
			}
		}
	}
	return 0, fmt.Errorf("invalid rate %q", s)
}

func Host(addr net.Addr) netip.Addr {
	a, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.Addr{}
	}
	return a.Addr().Unmap()
}

type Size int64

func (s *Size) UnmarshalJSON(data []byte) error {
	n, err := strconv.ParseInt(string(data), 10, 64)
	if err == nil {
		*s = Size(n)
	}
	return err
}

func (s *Size) UnmarshalText(text []byte) error {
	input := string(text)
	for suffix, scale := range map[string]int64{"KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30} {
		if value, ok := strings.CutSuffix(input, suffix); ok {
			n, err := strconv.ParseUint(value, 10, 32)
			if err == nil {
				*s = Size(int64(n) * scale)
				return nil
			}
		}
	}
	return errors.New("expected a non-negative integer size in KiB, MiB or GiB")
}
