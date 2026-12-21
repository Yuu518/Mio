package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func serveDNS(t testing.TB, network string, handler dns.HandlerFunc) string {
	t.Helper()
	s := &dns.Server{Handler: handler}
	ready := make(chan struct{})
	s.NotifyStartedFunc = func() { close(ready) }
	var addr net.Addr
	var err error
	if network == "udp" {
		s.PacketConn, err = net.ListenPacket(network, "127.0.0.1:0")
		if err == nil {
			addr = s.PacketConn.LocalAddr()
		}
	} else {
		s.Listener, err = net.Listen(network, "127.0.0.1:0")
		if err == nil {
			addr = s.Listener.Addr()
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if err := s.ActivateAndServe(); err != nil {
			t.Error(err)
		}
	}()
	<-ready
	t.Cleanup(func() { s.Shutdown() })
	return network + "://" + addr.String()
}

func BenchmarkExchange(b *testing.B) {
	for _, network := range []string{"udp", "tcp"} {
		b.Run(network, func(b *testing.B) {
			var peers sync.Map
			addr := serveDNS(b, network, func(w dns.ResponseWriter, q *dns.Msg) {
				peers.Store(w.RemoteAddr().String(), true)
				w.WriteMsg(new(dns.Msg).SetReply(q))
			})
			a, err := Parse(addr)
			if err != nil {
				b.Fatal(err)
			}
			defer a.Close()
			b.ReportAllocs()
			for b.Loop() {
				if _, err := a.Exchange(b.Context(), Address("bench.example", false)); err != nil {
					b.Fatal(err)
				}
			}
			n := 0
			peers.Range(func(_, _ any) bool { n++; return true })
			b.ReportMetric(float64(n), "peers")
		})
	}
}

func TestResponseKinds(t *testing.T) {
	q := Address("test.example", false)
	for _, tc := range []struct {
		records []string
		kind    Kind
		ttl     time.Duration
	}{
		{[]string{"other.example. 90 IN A 192.0.2.1"}, NoData, 0},
		{[]string{"test.example. 90 IN AAAA 2001:db8::1"}, NoData, 0},
		{[]string{"test.example. 30 IN CNAME next.example."}, Incomplete, 0},
		{[]string{"test.example. 30 IN CNAME next.example.", "next.example. 20 IN CNAME TEST.example."}, Invalid, 0},
		{[]string{"last.example. 60 IN A 192.0.2.7", "test.example. 30 IN CNAME next.example.", "next.example. 40 IN CNAME LAST.example.", "last.example. 60 IN A 192.0.2.7"}, Positive, 30 * time.Second},
	} {
		m := &Message{new(dns.Msg).SetReply(q.msg)}
		for _, s := range tc.records {
			rr, err := dns.NewRR(s)
			if err != nil {
				t.Fatal(err)
			}
			m.msg.Answer = append(m.msg.Answer, rr)
		}
		if m.Kind() != tc.kind || m.TTL(time.Minute) != tc.ttl {
			t.Fatal(tc, m.Kind(), m.TTL(time.Minute))
		}
		if m.Positive() && len(m.IPs("test.example", false)) != 1 {
			t.Fatal("duplicate addresses")
		}
	}
}

func TestSharedDatagrams(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var peers sync.Map
	addr := serveDNS(t, "udp", func(w dns.ResponseWriter, q *dns.Msg) {
		peers.Store(w.RemoteAddr().String(), true)
		if q.Question[0].Name == "hold.example." {
			close(started)
			select {
			case <-release:
			case <-time.After(time.Second):
			}
		}
		w.WriteMsg(new(dns.Msg).SetReply(q))
	})
	a, err := Parse(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	one, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { _, err := a.Exchange(one, Address("hold.example", false)); done <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	stop()
	if <-done == nil {
		t.Fatal("canceled request succeeded")
	}
	close(release)
	q := Address("test.example", false)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			m, err := a.Exchange(ctx, q)
			if err != nil || m.msg.Id != q.msg.Id {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	n := 0
	peers.Range(func(_, _ any) bool { n++; return true })
	if n != 1 {
		t.Fatal(n)
	}
}

func TestEncryptedReuse(t *testing.T) {
	certs := httptest.NewTLSServer(nil)
	cert := certs.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certs.Certificate())
	certs.Close()
	for _, name := range []string{"tls", "quic", "tls-domain", "quic-domain"} {
		t.Run(name, func(t *testing.T) {
			scheme, domain := strings.CutSuffix(name, "-domain")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}}
			if domain {
				cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					if hello.ServerName != "example.com" {
						t.Errorf("unexpected SNI %q", hello.ServerName)
					}
					return nil, nil
				}
			}
			var opened atomic.Int32
			var addr string
			if scheme == "tls" {
				ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				addr = ln.Addr().String()
				go func() {
					for {
						conn, err := ln.Accept()
						if err != nil {
							return
						}
						opened.Add(1)
						go func() {
							defer conn.Close()
							c := &dns.Conn{Conn: conn}
							for {
								m, err := c.ReadMsg()
								if err != nil {
									return
								}
								if c.WriteMsg(new(dns.Msg).SetReply(m)) != nil {
									return
								}
							}
						}()
					}
				}()
			} else {
				ln, err := quic.ListenAddr("127.0.0.1:0", cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				addr = ln.Addr().String()
				go func() {
					for {
						conn, err := ln.Accept(ctx)
						if err != nil {
							return
						}
						opened.Add(1)
						go func() {
							for {
								stream, err := conn.AcceptStream(ctx)
								if err != nil {
									return
								}
								go func() {
									defer stream.Close()
									data, err := io.ReadAll(stream)
									if err != nil || len(data) < 14 {
										return
									}
									if binary.BigEndian.Uint16(data[2:]) != 0 {
										t.Error("nonzero DoQ ID")
									}
									data[4] |= 0x80
									stream.Write(data)
								}()
							}
						}()
					}
				}()
			}
			var lookup Lookup
			if domain {
				addr = strings.Replace(addr, "127.0.0.1", "example.com", 1)
				lookup = loopbackLookup
			}
			a, err := ParseWithResolver(scheme+"://"+addr, lookup)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			if scheme == "tls" {
				a.tcp.client.TLSConfig.RootCAs = roots
			} else {
				a.quic.tls.RootCAs = roots
			}
			q := Address("secure.example", false)
			query := func() {
				if _, err := a.Exchange(ctx, q); err != nil {
					t.Error(err)
				}
			}
			if scheme == "quic" {
				var wg sync.WaitGroup
				for range 32 {
					wg.Go(query)
				}
				wg.Wait()
			} else {
				for range 8 {
					query()
				}
			}
			if opened.Load() != 1 {
				t.Fatal("connections", opened.Load())
			}
		})
	}
}

func TestTCPReconnect(t *testing.T) {
	var hits atomic.Int32
	addr := serveDNS(t, "tcp", func(w dns.ResponseWriter, q *dns.Msg) {
		hits.Add(1)
		w.WriteMsg(new(dns.Msg).SetReply(q))
		w.Close()
	})
	a, err := Parse(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for range 4 {
		if _, err := a.Exchange(ctx, Address("retry.example", false)); err != nil {
			t.Fatal(err)
		}
	}
	if hits.Load() != 4 {
		t.Fatal(hits.Load())
	}
}

func TestTruncatedRetryAndReuse(t *testing.T) {
	tcp := serveDNS(t, "tcp", func(w dns.ResponseWriter, q *dns.Msg) {
		w.WriteMsg(new(dns.Msg).SetReply(q))
	})
	udp := serveDNS(t, "udp", func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		reply.Truncated = true
		w.WriteMsg(reply)
	})
	a, err := Parse(udp)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	a.tcp.addr = tcp[len("tcp://"):]
	var reuse []bool
	a = a.OnConnection(func(v bool) { reuse = append(reuse, v) })
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for range 2 {
		q := Address("truncated.example", false)
		m, err := a.Exchange(ctx, q)
		if err != nil || m.msg.Truncated || m.msg.Id != q.msg.Id {
			t.Fatal(err)
		}
	}
	if len(reuse) != 4 || reuse[0] || reuse[1] || !reuse[2] || !reuse[3] {
		t.Fatal(reuse)
	}
}

func loopbackLookup(ctx context.Context, host string, ipv6 bool) ([]netip.Addr, error) {
	if host != "example.com" || ipv6 {
		return nil, nil
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func TestWebResolvers(t *testing.T) {
	for _, scheme := range []string{"https", "h3"} {
		t.Run(scheme, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				host, _, err := net.SplitHostPort(r.Host)
				if err != nil || host != "example.com" || r.TLS.ServerName != "example.com" || r.URL.Path != "/custom" {
					t.Errorf("host=%s SNI=%s path=%s", r.Host, r.TLS.ServerName, r.URL.Path)
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || len(body) < 12 {
					t.Error("invalid request")
					return
				}
				body[2] |= 0x80
				w.Header().Set("Content-Type", "application/dns-message")
				w.Write(body)
			})
			srv := httptest.NewTLSServer(handler)
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			addr := srv.Listener.Addr().String()
			if scheme == "h3" {
				conn, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				addr = conn.LocalAddr().String()
				h := &http3.Server{Handler: handler, TLSConfig: srv.TLS.Clone()}
				defer h.Close()
				go func() {
					if err := h.Serve(conn); err != nil && err != http.ErrServerClosed {
						t.Error(err)
					}
				}()
			}
			addr = strings.Replace(addr, "127.0.0.1", "example.com", 1)
			a, err := ParseWithResolver(scheme+"://"+addr+"/custom", loopbackLookup)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			cfg := &tls.Config{RootCAs: roots}
			switch tr := a.web.Transport.(type) {
			case *http.Transport:
				tr.TLSClientConfig = cfg
			case *http3.Transport:
				tr.TLSClientConfig = cfg
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if _, err = a.Exchange(ctx, Address("website.example", false)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTCPResolvers(t *testing.T) {
	addr := serveDNS(t, "tcp", func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(new(dns.Msg).SetReply(q)) })
	for _, tc := range []struct {
		host   string
		lookup Lookup
	}{
		{"localhost", nil},
		{"example.com", loopbackLookup},
	} {
		a, err := ParseWithResolver(strings.Replace(addr, "127.0.0.1", tc.host, 1), tc.lookup)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err = a.Exchange(ctx, Address("site.example", false))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
}
