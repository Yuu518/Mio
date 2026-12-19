package shadowsocks

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"mio/config"
	"mio/protocol"
)

type splitConn struct{ net.Conn }

func (c splitConn) Read(b []byte) (int, error) {
	return c.Conn.Read(b[:min(3, len(b))])
}

func TestSingleKeyStream(t *testing.T) {
	const method = "2022-blake3-aes-128-gcm"
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	in := config.Inbound{Protocol: "shadowsocks", Method: method, Users: []config.User{{ID: 7}}}
	cred := protocol.Credentials{Users: map[int64]protocol.Credential{7: {Key: key}}}
	dst := netip.MustParseAddrPort("[2001:db8::1]:443")
	handle := protocol.Handle{Stream: func(_ context.Context, id int64, _ net.Conn, target protocol.Destination) error {
		if id != 7 || target.IP != dst.Addr() || target.Port != dst.Port() {
			return errors.New("wrong single-key user or target")
		}
		return nil
	}}
	server, err := (Adapter{}).New(in, cred, handle)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Retire()
	client, err := (Adapter{}).Client(config.Proxy{Method: method, Password: key})
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	left.SetDeadline(time.Now().Add(3 * time.Second))
	right.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan error, 1)
	go func() {
		defer left.Close()
		done <- server.TCP(t.Context(), splitConn{left})
	}()
	_, err = client.TCP(right, dst)
	if serveErr := <-done; serveErr != nil || err != nil {
		t.Fatal(serveErr, err)
	}
}
