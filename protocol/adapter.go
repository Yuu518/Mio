package protocol

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/netip"
	"strings"
	"time"

	"mio/config"
	"mio/userindex"
)

var ErrAuthentication = errors.New("invalid credentials")

type Destination struct {
	IP     netip.Addr
	Domain string
	Port   uint16
}

type sourcePortKey struct{}

func WithSourcePort(ctx context.Context, port uint16) context.Context {
	if port == 0 {
		return ctx
	}
	return context.WithValue(ctx, sourcePortKey{}, port)
}

func SourcePort(ctx context.Context) uint16 {
	port, _ := ctx.Value(sourcePortKey{}).(uint16)
	return port
}

type PacketHandler func(netip.AddrPort, []byte) error

type Server struct {
	Rekey        func(Credentials) (*Server, error)
	Retire       func()
	ALPN         []string
	Managed      func(Host) (Listener, error)
	TCP          func(context.Context, net.Conn) error
	Connected    func(net.Conn, net.Conn) (net.Conn, error)
	TCPFrameSize int
	Packet       func(context.Context, net.PacketConn) PacketHandler
	Listen       func(net.PacketConn, Host) (Listener, error)
	Authenticate func(string) int64
	Passwords    iter.Seq2[string, int64]
}
type Listener interface {
	Serve() error
	Close() error
}
type Host struct {
	ECH          func(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error)
	Context      context.Context
	Stream       func(context.Context, int64, netip.Addr, net.Conn, Destination) error
	Packet       func(context.Context, int64, netip.Addr, Datagrams) error
	Certificate  func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	Authenticate func(string) string
	Current      func() *Server
	TCP          func(string, netip.Addr, string) (net.Conn, error)
	UDP          func(string, netip.Addr, Datagrams) error
	Idle         time.Duration
}
type Datagrams interface {
	ReadFrom([]byte) (int, string, error)
	WriteTo([]byte, string) (int, error)
	Close() error
}
type Buffer interface {
	Bytes() []byte
	Release()
}
type DatagramBuffer = Buffer
type StreamReader interface {
	ReadChunk() (Buffer, error)
}
type BufferedStreamReader interface {
	StreamReader
	TryReadChunk() (Buffer, error)
}
type TCPReader interface {
	ReadTCPConn() *net.TCPConn
}
type TCPWriter interface {
	WriteTCPConn() *net.TCPConn
}
type StreamWriter interface {
	PrepareWrite([]byte) ([]byte, func([]byte) (int, error))
}
type BufferedStreamWriter interface {
	StreamWriter
	WriteBuffer(int) Buffer
}
type DatagramReader interface {
	ReadDatagram() (DatagramBuffer, string, error)
}
type Handle struct {
	Stream func(context.Context, int64, net.Conn, Destination) error
	Packet func(context.Context, int64, netip.Addr, Datagrams) error
}

func SS2022Method(method string) (string, int) {
	switch method {
	case "2022-blake3-aes-128-gcm":
		return "ss2022_aes128", 16
	case "2022-blake3-aes-256-gcm":
		return "ss2022_aes256", 32
	default:
		return "", 0
	}
}

type Credential struct {
	Key    string
	Secret string
}

type Credentials struct {
	Indexed   userindex.Index[int64, Credential] `json:"-"`
	Users     map[int64]Credential
	ServerKey string
	Obfs      string
}

type Adapter interface {
	Read(config.Inbound) (Credentials, error)
	New(config.Inbound, Credentials, Handle) (*Server, error)
}

type Lookup func(string) (Adapter, error)

func ReadSecret(path string) (string, error) {
	if path == "" {
		return "", errors.New("missing secret file")
	}
	raw, err := config.ReadFile(path, 4096)
	if err != nil {
		return "", err
	}
	value := strings.TrimRight(string(raw), "\r\n")
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return "", errors.New("secret must be a single nonempty line")
	}
	return value, nil
}

func readCredential(source config.SecretSource) (string, error) {
	if source.File == "" {
		return source.Value, nil
	}
	value, err := ReadSecret(source.File)
	if err != nil {
		return "", err
	}
	return value, source.Validate(value)
}

func ReadUsers(in config.Inbound) (Credentials, error) {
	out := Credentials{ServerKey: in.ServerKey, Users: make(map[int64]Credential, len(in.Users))}
	if in.ServerKeyFile != "" {
		key, err := ReadSecret(in.ServerKeyFile)
		if err != nil {
			return out, err
		}
		out.ServerKey = key
	}
	for _, u := range in.Users {
		if _, exists := out.Users[u.ID]; exists {
			return out, fmt.Errorf("duplicate user or identifier collision for %s", u.Ref())
		}
		key, secret, err := u.Credentials(in.Protocol, in.Authentication)
		if err != nil {
			return out, fmt.Errorf("user %s: %w", u.Ref(), err)
		}
		var entry Credential
		entry.Key, err = readCredential(key)
		if err == nil {
			entry.Secret, err = readCredential(secret)
		}
		if err != nil {
			return out, fmt.Errorf("user %s: %w", u.Ref(), err)
		}
		out.Users[u.ID] = entry
	}
	return out, nil
}

func (c Credentials) Entry(id int64) Credential {
	if c.Users != nil {
		return c.Users[id]
	}
	return c.Indexed.Get(id)
}

func (c Credentials) Key(id int64) string {
	return c.Entry(id).Key
}

func (c Credentials) All() iter.Seq2[int64, string] {
	return func(yield func(int64, string) bool) {
		if c.Users == nil {
			for id, value := range c.Indexed.All() {
				if !yield(id, value.Key) {
					return
				}
			}
			return
		}
		for id, key := range c.Users {
			if !yield(id, key.Key) {
				return
			}
		}
	}
}

func (c Credentials) List(normalize func(string) (string, error)) ([]int64, []string, error) {
	ids := make([]int64, 0, len(c.Users)+c.Indexed.Len())
	keys := make([]string, 0, len(c.Users)+c.Indexed.Len())
	seen := make(map[string]bool, len(c.Users)+c.Indexed.Len())
	for id, value := range c.All() {
		if normalize != nil {
			var err error
			value, err = normalize(value)
			if err != nil {
				return nil, nil, fmt.Errorf("user %d: %w", id, err)
			}
		}
		if id <= 0 || value == "" || seen[value] {
			return nil, nil, errors.New("duplicate or invalid user credential")
		}
		seen[value] = true
		ids = append(ids, id)
		keys = append(keys, value)
	}
	if len(ids) == 0 {
		return nil, nil, errors.New("missing users")
	}
	return ids, keys, nil
}
