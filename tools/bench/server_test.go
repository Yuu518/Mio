package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mio/accounting"
	"mio/app"
	"mio/config"
	"mio/protocol"
	"mio/protocol/builtin"
	"mio/relay"
)

const cipherName = "2022-blake3-aes-128-gcm"

func (s settings) secret(kind string, id int) string {
	h := sha256.New()
	h.Write(s.Seed)
	fmt.Fprintf(h, "/%s/%d", kind, id)
	v := h.Sum(nil)[:16]
	if kind == "ss128" {
		return base64.StdEncoding.EncodeToString(v)
	}
	v[6] = v[6]&15 | 64
	v[8] = v[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", v[:4], v[4:6], v[6:8], v[8:10], v[10:])
}

func certificate(dir string, addr netip.Addr) ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(4 * time.Hour), IPAddresses: []net.IP{addr.AsSlice()}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err = os.WriteFile(filepath.Join(dir, "cert"), cert, 0600); err != nil {
		return nil, err
	}
	return cert, os.WriteFile(filepath.Join(dir, "key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600)
}

func (s settings) config(dir string, p stage) (config.Config, []byte, error) {
	var zero config.Config
	var cert []byte
	var err error
	var text strings.Builder
	fmt.Fprintf(&text, `state: {path: state.db, traffic-checkpoint-interval: %s}
limits:
  max-connections: 2200
  max-streams: 2400
  buffers: {tcp-relay: 96MiB}
route:
  final: reject
  rules:
    - ip-cidr: [%s/32]
      source-ip-cidr: [%s/32]
      port: [%d]
      action: direct
inbounds:
  - name: lab
    listen: "%s"
    port: %d
`, p.Checkpoint, s.A, s.A, targetPort, s.B, servicePort)
	field := "password-file"
	kind := p.Protocol
	switch kind {
	case "snell6":
		field = "psk-file"
		text.WriteString("    type: snell\n    version: 6\n    auth: per-user-psk\n")
	case "ss128":
		field = "key-file"
		fmt.Fprintf(&text, "    type: shadowsocks\n    cipher: %s\n    server-key-file: server\n", cipherName)
		if err = os.WriteFile(filepath.Join(dir, "server"), []byte(s.secret(kind, 0)), 0600); err != nil {
			return zero, nil, err
		}
	case "vless", "vmess", "trojan", "hysteria2":
		cert, err = certificate(dir, s.B)
		if err != nil {
			return zero, nil, err
		}
		if kind == "vmess" || kind == "vless" {
			field = "uuid-file"
		}
		fmt.Fprintf(&text, "    type: %s\n    certificate: cert\n    private-key: key\n", kind)
		if kind == "hysteria2" {
			text.WriteString("    transport: {type: quic}\n")
		}
	default:
		return zero, nil, errors.New("invalid protocol")
	}
	text.WriteString("    users:\n")
	for id := 1; id <= users; id++ {
		name := fmt.Sprintf("user-%d", id)
		if err = os.WriteFile(filepath.Join(dir, name), []byte(s.secret(kind, id)), 0600); err != nil {
			return zero, nil, err
		}
		fmt.Fprintf(&text, "      - name: %s\n        %s: %s\n", name, field, name)
	}
	cfg, err := config.Decode([]byte(text.String()), dir)
	return cfg, cert, err
}

type shutdown func() (totals, error)

type diagnostics struct {
	protocol.Adapter
	log *setupLog
}

func (d diagnostics) New(in config.Inbound, creds protocol.Credentials, handle protocol.Handle) (*protocol.Server, error) {
	stream := handle.Stream
	handle.Stream = func(ctx context.Context, id int64, c net.Conn, dst protocol.Destination) error {
		if start, ok := ctx.Value(traceKey{}).(time.Time); ok {
			d.log.add(start, time.Now())
		}
		return stream(ctx, id, c, dst)
	}
	srv, err := d.Adapter.New(in, creds, handle)
	if err != nil || srv.TCP == nil {
		return srv, err
	}
	next := srv.TCP
	srv.TCP = func(ctx context.Context, c net.Conn) error {
		err := next(context.WithValue(ctx, traceKey{}, time.Now()), c)
		if err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && !strings.Contains(err.Error(), "drain request") {
			fmt.Fprintln(os.Stderr, "session", c.RemoteAddr(), err)
		}
		return err
	}
	return srv, nil
}

func (s settings) serve(ctx context.Context, dir string, p stage, log *setupLog) (shutdown, []byte, error) {
	if !accountingStage(p) {
		buffers, err := relay.NewBuffers(users, 16<<20, 2<<20)
		if err != nil {
			return nil, nil, err
		}
		stop, err := listen(ctx, s.server(), s.A, func(ctx context.Context, c net.Conn) {
			if p.Protocol == "direct" {
				s.respond(c)
				return
			}
			remote, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp", s.target().String())
			if err != nil {
				return
			}
			buffers.TCP(ctx, c, remote, new(accounting.Counter), new(relay.Bandwidth), 20*time.Second, time.Second)
		})
		return func() (totals, error) { stop(); return totals{}, nil }, nil, err
	}
	cfg, cert, err := s.config(dir, p)
	if err != nil {
		return nil, nil, err
	}
	lookup := builtin.Lookup
	if p.Direction == "hold" {
		lookup = func(name string) (protocol.Adapter, error) {
			adapter, err := builtin.Lookup(name)
			return diagnostics{adapter, log}, err
		}
	}
	srv, err := app.StartContext(ctx, cfg, lookup)
	if err != nil {
		return nil, nil, err
	}
	closeServer := func() (totals, error) {
		var t totals
		var failure error
		select {
		case failure = <-srv.Errors():
		default:
		}
		if err := errors.Join(failure, srv.Close()); err != nil {
			return t, err
		}
		store, err := accounting.Open(cfg.State.Path, time.Hour, nil)
		if err != nil {
			return t, err
		}
		for i := range t {
			t[i].Up, t[i].Down, err = store.Usage("lab", cfg.Inbounds[0].Users[i].ID)
			if err != nil {
				break
			}
		}
		return t, errors.Join(err, store.Close())
	}
	return closeServer, cert, nil
}

func (s settings) hello(op byte) []byte {
	buf := make([]byte, 17)
	id := sha256.Sum256(s.Seed)
	copy(buf, id[:16])
	buf[16] = op
	return buf
}
