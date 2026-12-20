package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mio/config"
	"mio/protocol/testclient"
	"mio/testutil"
)

func certificate(t *testing.T, serial int64) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
}

func TestCertificateRotation(t *testing.T) {
	dir := testutil.Dir(t)
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	first, key := certificate(t, 1)
	second, next := certificate(t, 2)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(first)
	roots.AppendCertsFromPEM(second)
	write("cert", first)
	write("key", key)
	write("password", []byte("secret"))
	target := httptest.NewServer(http.NotFoundHandler())
	defer target.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	xh, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		ln.Close()
		xh.Close()
		t.Fatal(err)
	}
	addr, xaddr := ln.Addr().String(), xh.Addr().String()
	quic := udp.LocalAddr().(*net.UDPAddr)
	body := fmt.Sprintf(`inbounds:
  - name: test
    type: http
    listen: 127.0.0.1
    port: %d
    certificate: cert
    private-key: key
    username: alice
    password-file: password
  - name: split
    type: vless
    listen: 127.0.0.1
    port: %d
    certificate: cert
    private-key: key
    uuid: b287d55e-43d7-4017-9a63-8c9a919089c0
    transport: {type: xhttp, path: /split}
  - name: quic
    type: hysteria2
    listen: 127.0.0.1
    port: %d
    certificate: cert
    private-key: key
    password-file: password
`, ln.Addr().(*net.TCPAddr).Port, xh.Addr().(*net.TCPAddr).Port, quic.Port)
	ln.Close()
	xh.Close()
	udp.Close()
	write("config.yaml", []byte(body))
	path := filepath.Join(dir, "config.yaml")
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- run(ctx, c, supervisor{}) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	dial := func(address string, serial int64) *tls.Conn {
		t.Helper()
		end := time.Now().Add(5 * time.Second)
		for {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", address, &tls.Config{RootCAs: roots})
			if err == nil {
				if conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64() == serial {
					return conn
				}
				conn.Close()
			}
			if time.Now().After(end) {
				t.Fatal("waiting for certificate", serial, address, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	probe := func(serial int64) *testclient.Hysteria {
		t.Helper()
		dial(xaddr, serial).Close()
		trust := x509.NewCertPool()
		if serial == 1 {
			trust.AppendCertsFromPEM(first)
		} else {
			trust.AppendCertsFromPEM(second)
		}
		client, err := testclient.Connect(quic, &tls.Config{RootCAs: trust, ServerName: "127.0.0.1"}, "secret", "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		conn := dial(addr, serial)
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		req, err := http.NewRequest("GET", target.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Proxy-Authorization", "Basic YWxpY2U6c2VjcmV0")
		if err := req.WriteProxy(conn); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatal("proxy credentials or routing changed", resp.Status)
		}
		return client
	}
	original := probe(1)
	write("password", []byte("another-password"))
	write("config.yaml", []byte(body+"route: {final: reject}\n"))
	write("cert", second)
	time.Sleep(2300 * time.Millisecond)
	probe(1)
	write("key", next)
	probe(2)
	stream, err := original.TCP(target.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(2 * time.Second))
	req, err := http.NewRequest("GET", target.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = req.Write(stream); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(stream), req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatal("existing QUIC session lost", resp.Status)
	}
}
