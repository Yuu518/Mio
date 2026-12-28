package server

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/netip"
	"sync/atomic"
	"time"

	"mio/adapter"
	mtls "mio/common/tls"
	"mio/common/userindex"
	"mio/option"
	"mio/route"
	"mio/route/rule"
	"mio/service/accounting"
	"mio/service/panel/xboard"
	"mio/transport/xtransport"
)

type node struct {
	plugin                         *option.Plugin
	router                         route.Router
	transportLayer                 *xtransport.Transport
	rate                           *accounting.Rate
	remoteTime                     time.Time
	unix                           string
	transport, path, host, service string
	hosts                          []string
	accepted                       *atomic.Uint64
	scope                          string
	panelName                      string
	remote                         map[int64][]netip.Addr

	name, protocol, display string
	digest                  [32]byte
	serve                   *adapter.Server
	tcp, udp, multiplex     bool
	wire                    [32]byte
	tls                     *tls.Config
	files                   mtls.CertificateFiles
	certDigest              mtls.CertificateDigest
	users                   userindex.Index[int64, *user]
	panel                   *xboard.Snapshot
	expires                 time.Time
	counts                  map[int64]int
	updates                 []adjustment
}

func (n *node) policy(t *rule.Table, snap *xboard.Snapshot) error {
	for _, d := range snap.DNS {
		if err := n.router.AddDNSRule(d.Match, d.Server); err != nil {
			return err
		}
	}
	var err error
	n.router.Table, err = t.With(snap.Rules, snap.Outbounds)
	return err
}

func makeNode(in option.Inbound, cred adapter.Credentials, old *node, factory adapter.Inbound, panel *xboard.Snapshot) (*node, error) {
	if in.DecryptionFile != "" {
		v, err := adapter.ReadSecret(in.DecryptionFile)
		if err != nil {
			return nil, err
		}
		in.Decryption = v
	}
	if in.Reality != nil && in.Reality.KeyFile != "" {
		v, err := adapter.ReadSecret(in.Reality.KeyFile)
		if err != nil {
			return nil, err
		}
		r := *in.Reality
		r.Key = v
		in.Reality = &r
	}
	if panel != nil && in.Transport == "ws" {
		in.Host = ""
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
		settings.TLS = &option.TLS{}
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
		n.serve, err = factory.New(in, cred, adapter.Handle{Stream: handleStream, Packet: handlePacket})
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
