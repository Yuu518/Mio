package tuic

import (
	"crypto/tls"
	"net"
	"time"

	aTLS "github.com/sagernet/sing/common/tls"
)

type tlsConfig struct {
	cfg     *tls.Config
	timeout time.Duration
}

func (t *tlsConfig) ServerName() string                   { return t.cfg.ServerName }
func (t *tlsConfig) SetServerName(s string)               { t.cfg.ServerName = s }
func (t *tlsConfig) NextProtos() []string                 { return t.cfg.NextProtos }
func (t *tlsConfig) SetNextProtos(v []string)             { t.cfg.NextProtos = v }
func (t *tlsConfig) HandshakeTimeout() time.Duration      { return t.timeout }
func (t *tlsConfig) SetHandshakeTimeout(d time.Duration)  { t.timeout = d }
func (t *tlsConfig) STDConfig() (*tls.Config, error)      { return t.cfg, nil }
func (t *tlsConfig) Client(c net.Conn) (aTLS.Conn, error) { return tls.Client(c, t.cfg), nil }
func (t *tlsConfig) Server(c net.Conn) (aTLS.Conn, error) { return tls.Server(c, t.cfg), nil }
func (t *tlsConfig) Clone() aTLS.Config                   { return &tlsConfig{t.cfg.Clone(), t.timeout} }
func (t *tlsConfig) Start() error                         { return nil }
func (t *tlsConfig) Close() error                         { return nil }
