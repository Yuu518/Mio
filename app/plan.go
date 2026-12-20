package app

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"mio/accounting"
	"mio/adapter/xtransport"
	"mio/config"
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
	dns                            []dnsRule
	remote                         map[int64][]netip.Addr

	name, protocol, display string
	digest                  [32]byte
	serve                   *protocol.Server
	tcp, udp, multiplex     bool
	wire                    [32]byte
	tls                     *tls.Config
	files                   certificateFiles
	certDigest              certificateDigest
	users                   userindex.Index[int64, *user]
	panel                   *xboard.Snapshot
	expires                 time.Time
	counts                  map[int64]int
	updates                 []adjustment
}

type plan struct {
	nodes   map[string]*node
	sockets map[string]string
	table   *route.Table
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
	var err error
	n.routes, err = t.With(snap.Rules, snap.Outbounds)
	return err
}

func build(c config.Config, lookup protocol.Lookup) (*plan, error) {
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
	p := &plan{nodes: make(map[string]*node), table: table}
	for _, in := range c.Inbounds {
		if !in.Active() {
			continue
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
		n, err := makeNode(in, cred, nil, adapter, nil)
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
	if in.TLS != nil {
		if err := n.loadCertificate(in.TLS, old); err != nil {
			return nil, err
		}
	}
	layer, err := xtransport.New(in)
	if err != nil {
		return nil, err
	}
	n.transportLayer = layer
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
