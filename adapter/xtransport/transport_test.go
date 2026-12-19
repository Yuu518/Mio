package xtransport

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	xn "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/kcp"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"

	"mio/config"
)

func TestTransports(t *testing.T) {
	for _, kind := range []string{"stream-one", "packet-up", "stream-up", "mkcp", "seed"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr()
			ln.Close()
			dest := xn.DestinationFromAddr(addr)
			in := config.Inbound{Transport: "xhttp", Path: "/mio", XHTTP: config.HTTPOptions{Mode: kind}}
			if kind == "mkcp" || kind == "seed" {
				in = config.Inbound{Transport: "mkcp"}
				if kind == "seed" {
					in.KCP.Seed = "example"
					in.KCP.Header.Type = "srtp"
				}
			}
			layer, err := New(in, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			srv, err := layer.Listen(ctx, addr.String())
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			ready := make(chan error, 1)
			go func() {
				c, e := srv.Accept()
				if e == nil {
					defer c.Close()
					_, e = io.CopyN(c, c, 4)
					if e == nil {
						var closeSignal [1]byte
						c.Read(closeSignal[:])
					}
				}
				ready <- e
			}()
			var c net.Conn
			if in.Transport == "mkcp" {
				c, err = kcp.DialKCP(ctx, dest, layer.stream)
			} else {
				dialer, e := splithttp.NewDialer(ctx, layer.stream)
				if e != nil {
					t.Fatal(e)
				}
				defer dialer.(io.Closer).Close()
				c, err = dialer.Dial(ctx, dest)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			if _, err = c.Write([]byte("mio!")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 4)
			if _, err = io.ReadFull(c, b); err != nil || string(b) != "mio!" {
				t.Fatal(b, err)
			}
			if _, err = c.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-ready:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func TestXHTTPTLS(t *testing.T) {
	src := httptest.NewTLSServer(nil)
	addr := src.Listener.Addr().String()
	pair := src.TLS.Certificates[0]
	src.Close()
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	layer, err := New(config.Inbound{Transport: "xhttp", Path: "/split", TLS: &config.TLS{}}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	if err != nil {
		t.Fatal(err)
	}
	l, err := layer.Listen(t.Context(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("XHTTP did not negotiate HTTP/2")
	}
}

func TestReality(t *testing.T) {
	target := httptest.NewUnstartedServer(http.NotFoundHandler())
	target.EnableHTTP2 = true
	target.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	target.StartTLS()
	defer target.Close()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spec := &config.Reality{Target: target.Listener.Addr().String(), ServerName: "example.com", Key: base64.RawURLEncoding.EncodeToString(key.Bytes()), ShortID: "abcd"}
	layer, err := New(config.Inbound{Reality: spec}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	layer.Activate()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ready := make(chan error, 1)
	go func() {
		raw, e := ln.Accept()
		if e == nil {
			defer raw.Close()
			raw.SetDeadline(time.Now().Add(9 * time.Second))
			var c net.Conn
			c, e = layer.Handshake(ctx, raw)
			if e == nil {
				_, e = io.CopyN(c, c, 3)
			}
		}
		ready <- e
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(9 * time.Second))
	c, err := reality.UClient(raw, &reality.Config{ServerName: spec.ServerName, PublicKey: key.PublicKey().Bytes(), ShortId: layer.reality.ShortIds[0], Fingerprint: "chrome", SpiderX: "/", SpiderY: make([]int64, 10)}, ctx, xn.DestinationFromAddr(ln.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write([]byte("mio")); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 3)
	if _, err = io.ReadFull(c, data); err != nil || string(data) != "mio" {
		t.Fatal(err)
	}
	if err = <-ready; err != nil {
		t.Fatal(err)
	}
}
