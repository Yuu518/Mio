package hysteria2

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"

	"mio/config"
	"mio/protocol"
)

func TestRepeatedFragmentID(t *testing.T) {
	ts := httptest.NewTLSServer(nil)
	pair := ts.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ts.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	const key = "fragment-test"
	server, err := (Adapter{}).New(config.Inbound{Protocol: "hysteria2", TLS: &config.TLS{}}, protocol.Credentials{Users: map[int64]protocol.Credential{7: {Key: key}}}, protocol.Handle{})
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan string, 2)
	host := protocol.Host{
		Context: ctx, Idle: time.Minute,
		Certificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil },
		Current:     func() *protocol.Server { return server },
		Authenticate: func(k string) string {
			if server.Authenticate(k) == 7 {
				return "user"
			}
			return ""
		},
		UDP: func(id string, _ netip.Addr, c protocol.Datagrams) error {
			if id != "user" {
				t.Error("wrong user")
				return net.ErrClosed
			}
			b := make([]byte, 2048)
			for range 2 {
				n, addr, err := c.ReadFrom(b)
				if err != nil {
					return err
				}
				if addr != "127.0.0.1:53" {
					t.Errorf("unexpected address %s", addr)
				}
				received <- string(b[:n])
			}
			return nil
		},
	}
	l, err := server.Listen(pc, host)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- l.Serve() }()
	defer func() { l.Close(); <-done }()
	tc := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"h3"}}
	conn, err := quic.DialAddr(ctx, pc.LocalAddr().String(), tc, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	tr := &http3.Transport{}
	client := tr.NewClientConn(conn)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Hysteria-Auth", key)
	resp, err := client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 233 {
		t.Fatal(resp.Status)
	}
	const dst = "127.0.0.1:53"
	for i := range 2 {
		body := bytes.Repeat([]byte{byte(i + 1)}, 1200)
		for j := range 2 {
			index := i ^ j
			frame := []byte{0, 0, 0, 1, 0, 51, byte(index), 2, byte(len(dst))}
			frame = append(frame, dst...)
			if err = conn.SendDatagram(append(frame, body[index*600:(index+1)*600]...)); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case got := <-received:
			if got != string(body) {
				t.Fatal("unexpected reassembled payload")
			}
		case err := <-done:
			done <- err
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatalf("packet %d: %v", i, ctx.Err())
		}
	}
}
