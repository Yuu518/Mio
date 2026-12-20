package app

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"mio/accounting"
	"mio/adapter/xtransport"
	"mio/config"
	"mio/logging"
	"mio/panel/xboard"
	"mio/protocol"
	"mio/relay"
	"mio/route"
	"mio/userindex"
)

type user struct {
	ref       config.UserRef
	token     string
	udp       int
	digest    [32]byte
	count     atomic.Int64
	settings  userSettings
	bandwidth *relay.Bandwidth
}

type userSettings struct{ max, up, down, maxUDP int64 }

type adjustment struct {
	id       int64
	user     *user
	settings userSettings
	shared   *relay.Bandwidth
}

type node struct {
	plugin                         *config.Plugin
	clients                        map[string]*protocol.Client
	transportLayer                 *xtransport.Transport
	rate                           *accounting.Rate
	remoteTime                     time.Time
	unix                           string
	transport, path, host, service string
	hosts                          []string
	accepted                       *atomic.Uint64
	scope                          string
	panelName                      string
	routes                         *route.Table
	extra                          []config.Rule
	outbounds                      []config.Outbound
	dns                            []dnsRule
	remote                         map[int64][]netip.Addr

	name, protocol, display string
	digest                  [32]byte
	serve                   *protocol.Server
	tcp, udp, multiplex     bool
	wire                    [32]byte
	tls                     *tls.Config
	users                   userindex.Index[int64, *user]
	panel                   *xboard.Snapshot
	expires                 time.Time
	counts                  map[int64]int
	updates                 []adjustment
}

type plan struct {
	nodes           map[string]*node
	sockets         map[string]string
	table           *route.Table
	concurrent      bool
	blockBitTorrent bool
}

type dnsRule struct {
	match  *route.Table
	server string
}

func (p *plan) routes(addr string) *route.Table {
	if n := p.nodes[addr]; n != nil && n.routes != nil {
		return n.routes
	}
	return p.table
}
func (n *node) policy(t *route.Table, snap *xboard.Snapshot) error {
	if snap != nil {
		n.extra = snap.Rules
		n.outbounds = snap.Outbounds
		for _, d := range snap.DNS {
			var c config.Config
			c.Route.Final = "reject"
			c.Route.Rules = []config.Rule{d.Match}
			table, err := route.New(c)
			if err != nil {
				return err
			}
			n.dns = append(n.dns, dnsRule{table, d.Server})
		}
	}
	var err error
	n.routes, err = t.With(n.extra, n.outbounds)
	return err
}

func build(c config.Config, previous *plan, lookup protocol.Lookup) (*plan, error) {
	if lookup == nil && (len(c.Inbounds) > 0 || len(c.Panels) > 0) {
		return nil, errors.New("missing protocol registry")
	}
	for _, panel := range c.Panels {
		if panel.Enabled != nil && !*panel.Enabled {
			continue
		}
		for _, name := range panel.Protocols {
			if _, err := lookup(name); err != nil {
				return nil, fmt.Errorf("panel %s permissions.protocols: %w", panel.Name, err)
			}
		}
	}
	table, err := route.New(c)
	if err != nil {
		return nil, err
	}
	p := &plan{nodes: make(map[string]*node), table: table, concurrent: c.Route.Concurrent, blockBitTorrent: c.Route.BlockBitTorrent}
	for _, in := range c.Inbounds {
		if !in.Active() {
			continue
		}
		var old *node
		if previous != nil {
			old = previous.nodes[in.Listen]
		}
		adapter, err := lookup(in.Protocol)
		if err != nil {
			return nil, fmt.Errorf("inbound %s: %w", in.Name, err)
		}
		if err := resolveMixedUsers(&in); err != nil {
			return nil, fmt.Errorf("inbound %s: %w", in.Name, err)
		}
		cred, err := adapter.Read(in)
		if err != nil {
			return nil, fmt.Errorf("inbound %s: %w", in.Name, err)
		}
		n, err := makeNode(in, cred, old, adapter, nil)
		if err != nil {
			return nil, fmt.Errorf("inbound %s: %w", in.Name, err)
		}
		p.nodes[in.Listen] = n
	}
	return p, nil
}

func makeNode(in config.Inbound, cred protocol.Credentials, old *node, adapter protocol.Adapter, panel *xboard.Snapshot) (*node, error) {
	if in.DecryptionFile != "" {
		v, err := protocol.ReadSecret(in.DecryptionFile)
		if err != nil {
			return nil, err
		}
		in.Decryption = v
	}
	if in.Reality != nil && in.Reality.KeyFile != "" {
		v, err := protocol.ReadSecret(in.Reality.KeyFile)
		if err != nil {
			return nil, err
		}
		r := *in.Reality
		r.Key = v
		in.Reality = &r
	}
	if err := in.Validate(); err != nil {
		return nil, err
	}
	n := &node{plugin: in.Plugin,
		rate: accounting.NewRate(), accepted: new(atomic.Uint64), panel: panel,
		name: in.Name, display: in.Name, protocol: in.Protocol, transport: in.Transport,
		multiplex: in.Mux.Enabled || in.Transport == "h2" || in.Transport == "grpc" || in.Protocol == "anytls",
		unix:      in.ListenUnix, tcp: in.Allows("tcp"), udp: in.Allows("udp"),
		path: in.Path, host: in.Host, hosts: in.Hosts, service: in.Service,
	}
	if in.Unix {
		n.unix = in.Listen
	}
	if old != nil && old.name == in.Name && old.accepted != nil {
		n.accepted = old.accepted
		n.rate = old.rate
	}
	if in.Host != "" && in.Transport == "h2" {
		n.hosts = append([]string{in.Host}, in.Hosts...)
	}
	var cert, key []byte
	if in.TLS != nil {
		cert, key = in.TLS.Cert, in.TLS.Key
		if len(cert) == 0 && len(key) == 0 {
			var err error
			cert, err = config.ReadFile(in.TLS.CertFile, 1<<20)
			if err != nil {
				return nil, err
			}
			key, err = config.ReadFile(in.TLS.KeyFile, 1<<20)
			if err != nil {
				return nil, err
			}
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return nil, err
		}
		if pair.Leaf != nil && (time.Now().Before(pair.Leaf.NotBefore) || time.Now().After(pair.Leaf.NotAfter)) {
			return nil, errors.New("certificate outside validity period")
		}
		n.tls = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
		keys, err := echKeys(in.TLS)
		if err != nil {
			return nil, err
		}
		if len(keys) > 0 {
			n.tls.MinVersion = tls.VersionTLS13
			n.tls.EncryptedClientHelloKeys = keys
		}
	}
	layer, err := xtransport.New(in, cert, key)
	if err != nil {
		return nil, err
	}
	n.transportLayer = layer
	if in.Transport == "xhttp" {
		n.tls = nil
	}
	if err := n.prepareUsers(in, cred, old); err != nil {
		return nil, err
	}
	settings := in
	settings.Users = nil
	if settings.TLS != nil {
		settings.TLS = &config.TLS{}
	}
	h := sha256.New()
	if err := json.NewEncoder(h).Encode([]any{settings, cred.Obfs}); err != nil {
		return nil, err
	}
	h.Sum(n.wire[:0])
	h.Reset()
	if err := json.NewEncoder(h).Encode([]any{settings, cred}); err != nil {
		return nil, err
	}
	h.Sum(n.digest[:0])
	switch {
	case old != nil && old.digest == n.digest && (old.panel == nil && panel == nil || old.panel != nil && panel != nil && old.panel.Credentials.Indexed == cred.Indexed):
		n.serve = old.serve
	case old != nil && old.digest == n.digest && old.serve.Rekey != nil && old.panel != nil && panel != nil:
		n.serve, err = old.serve.Rekey(cred)
	default:
		n.serve, err = adapter.New(in, cred, protocol.Handle{Stream: handleStream, Packet: handlePacket})
	}
	if err != nil {
		return nil, err
	}
	if n.tls != nil {
		n.tls.NextProtos = n.serve.ALPN
		if n.transport == "h2" || n.transport == "grpc" {
			n.tls.NextProtos = []string{"h2"}
		}
	}
	return n, nil
}

func (s *Server) Reload(c config.Config) error {
	s.reload.Lock()
	defer s.reload.Unlock()
	s.control.Lock()
	defer s.control.Unlock()
	if s.closed || s.ctx.Err() != nil {
		return net.ErrClosed
	}
	a := s.cfg
	a.Log.Level = c.Log.Level
	if a.Log != c.Log {
		return logging.NewError("restart_required", "changing log settings other than log.level requires a restart")
	}
	if a.Route.Strategy != c.Route.Strategy {
		return logging.NewError("restart_required", "changing route.strategy requires a restart")
	}
	if a.Limits != c.Limits || a.Timeouts != c.Timeouts || a.State != c.State || a.Route.DialTimeout != c.Route.DialTimeout || !reflect.DeepEqual(a.DNS, c.DNS) || !reflect.DeepEqual(a.Panels, c.Panels) {
		return logging.NewError("restart_required", "changing limits, timeouts, route.dial-timeout, panels, DNS or state requires a restart")
	}
	p, err := build(c, s.current.Load(), s.lookup)
	if err != nil {
		return err
	}
	s.workers.Add(1)
	defer s.workers.Done()
	s.control.Unlock()
	err = p.table.Prepare(s.ctx, s.db)
	s.control.Lock()
	if err != nil {
		return err
	}
	if s.closed || s.ctx.Err() != nil {
		return net.ErrClosed
	}
	for addr, n := range s.current.Load().nodes {
		if strings.HasPrefix(n.name, "xboard:") {
			if p.nodes[addr] != nil {
				return fmt.Errorf("address %s already used by XBoard", addr)
			}
			copy := *n
			if err = copy.policy(p.table, nil); err != nil {
				return err
			}
			p.nodes[addr] = &copy
		}
	}
	applyLog, err := logging.PrepareLevel(s.logHandler, c.Log.Level)
	if err != nil {
		return err
	}
	if err = s.apply(p); err != nil {
		return err
	}
	applyLog()
	s.watchRules(p.table)
	return nil
}
