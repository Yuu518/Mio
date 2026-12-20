package shadowsocks

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"mio/accounting"
	"mio/config"
	"mio/protocol"
	"mio/relay"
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

func TestDownloadFrames(t *testing.T) {
	for _, tc := range []struct {
		method string
		size   int
		multi  bool
		frame  int
	}{
		{"2022-blake3-aes-128-gcm", 16, true, 65535},
		{"2022-blake3-aes-256-gcm", 32, false, 65535},
		{"aes-128-gcm", 16, false, 16383},
		{"chacha20-ietf-poly1305", 32, false, 16383},
	} {
		t.Run(tc.method, func(t *testing.T) {
			key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, tc.size))
			in := config.Inbound{Protocol: "shadowsocks", Method: tc.method, Users: []config.User{{ID: 7}}}
			cred := protocol.Credentials{Users: map[int64]protocol.Credential{7: {Key: key}}}
			if tc.multi {
				cred.ServerKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, tc.size))
				key = cred.ServerKey + ":" + key
			}
			buffers, err := relay.NewBuffers(1, 1<<20, 0)
			if err != nil {
				t.Fatal(err)
			}
			remote, source := net.Pipe()
			defer remote.Close()
			defer source.Close()
			var counter accounting.Counter
			var server *protocol.Server
			handle := protocol.Handle{Stream: func(ctx context.Context, _ int64, c net.Conn, _ protocol.Destination) error {
				return buffers.Transfer(ctx, c, remote, &counter, &relay.Bandwidth{}, time.Second, time.Second, server.TCPFrameSize, &relay.Totals{})
			}}
			server, err = (Adapter{}).New(in, cred, handle)
			if err != nil {
				t.Fatal(err)
			}
			if server.Retire != nil {
				defer server.Retire()
			}
			client, err := (Adapter{}).Client(config.Proxy{Method: tc.method, Password: key})
			if err != nil {
				t.Fatal(err)
			}
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			right.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan error, 1)
			go func() {
				defer left.Close()
				done <- server.TCP(t.Context(), left)
			}()
			c, err := client.TCP(right, netip.MustParseAddrPort("127.0.0.1:443"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			const warmup = 512 << 10
			payload := bytes.Repeat([]byte{0x5a}, warmup+4*65535)
			go func() {
				defer source.Close()
				source.Write([]byte{1})
				source.Write(payload)
			}()
			var reply [1]byte
			if n, err := c.Read(reply[:]); err != nil || n != 1 || reply[0] != 1 {
				t.Fatal("initial response", n, err)
			}
			got := make([]byte, len(payload))
			for offset := 0; offset < len(got); {
				n, err := c.Read(got[offset:])
				if err != nil {
					t.Fatal(err)
				}
				want := min(tc.frame, len(got)-offset)
				if offset < warmup {
					want = min(want, 32<<10)
				}
				if n != want {
					t.Fatalf("frame at offset %d has %d bytes, want %d", offset, n, want)
				}
				offset += n
			}
			c.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) || counter.Download.Load() != uint64(1+len(payload)) {
				t.Fatal("download data or accounting mismatch")
			}
		})
	}
}
