package constant

import "time"

const (
	HandshakeTimeout = 8 * time.Second
	UDPTimeout       = 2 * time.Minute
	IdleTimeout      = 30 * time.Minute
	HalfCloseTimeout = 30 * time.Second
	ShutdownTimeout  = 15 * time.Second
	DialTimeout      = 5 * time.Second
	DNSTimeout       = 3 * time.Second
)
