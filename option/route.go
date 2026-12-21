package option

import "errors"

type DialStrategy string

const (
	PreferIPv4 DialStrategy = "prefer-ipv4"
	PreferIPv6 DialStrategy = "prefer-ipv6"
	OnlyIPv4   DialStrategy = "only-ipv4"
	OnlyIPv6   DialStrategy = "only-ipv6"
)

func (s *DialStrategy) UnmarshalText(text []byte) error {
	switch v := DialStrategy(text); v {
	case PreferIPv4, PreferIPv6, OnlyIPv4, OnlyIPv6:
		*s = v
		return nil
	default:
		return errors.New("expected prefer-ipv4, prefer-ipv6, only-ipv4 or only-ipv6")
	}
}
