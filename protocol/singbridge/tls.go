package singbridge

import (
	"crypto/tls"
	"net"
	"time"

	aTLS "github.com/sagernet/sing/common/tls"
)

type TLSConfig struct {
	Config  *tls.Config
	timeout time.Duration
}

func (t *TLSConfig) ServerName() string                   { return t.Config.ServerName }
func (t *TLSConfig) SetServerName(s string)               { t.Config.ServerName = s }
func (t *TLSConfig) NextProtos() []string                 { return t.Config.NextProtos }
func (t *TLSConfig) SetNextProtos(v []string)             { t.Config.NextProtos = v }
func (t *TLSConfig) HandshakeTimeout() time.Duration      { return t.timeout }
func (t *TLSConfig) SetHandshakeTimeout(d time.Duration)  { t.timeout = d }
func (t *TLSConfig) STDConfig() (*tls.Config, error)      { return t.Config, nil }
func (t *TLSConfig) Client(c net.Conn) (aTLS.Conn, error) { return tls.Client(c, t.Config), nil }
func (t *TLSConfig) Server(c net.Conn) (aTLS.Conn, error) { return tls.Server(c, t.Config), nil }
func (t *TLSConfig) Clone() aTLS.Config                   { return &TLSConfig{t.Config.Clone(), t.timeout} }
func (t *TLSConfig) Start() error                         { return nil }
func (t *TLSConfig) Close() error                         { return nil }
