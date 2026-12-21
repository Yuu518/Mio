package shadowsocks

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"mio/config"
	"mio/protocol"
)

type streamWire struct {
	handshakeWire
	writes int
}

func (w *streamWire) Write(p []byte) (int, error) {
	w.writes++
	return w.data.Write(p)
}

func TestFirstFrames(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"} {
		t.Run(method, func(t *testing.T) {
			_, size := protocol.SS2022Method(method)
			key := func(n byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, max(16, size))) }
			cred := protocol.Credentials{Users: map[int64]protocol.Credential{7: {Key: key(1)}, 8: {Key: key(2)}}}
			password := key(2)
			frame := 16383
			if size > 0 {
				frame = 65535
				cred.ServerKey = key(3)
				password = cred.ServerKey + ":" + password
			}
			dst := netip.MustParseAddrPort("[2001:db8::1]:443")
			initial := bytes.Repeat([]byte{1}, 1200)
			reply := bytes.Repeat([]byte{2}, 2*frame)
			w := new(streamWire)
			client, err := (Adapter{}).Client(config.Proxy{Method: method, Password: password})
			if err != nil {
				t.Fatal(err)
			}
			c, err := client.EarlyTCP(w, dst)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if w.writes != 0 {
				t.Fatal("premature request")
			}
			if n, err := c.Write(initial); err != nil || n != len(initial) || w.writes != 1 {
				t.Fatal(n, err, w.writes)
			}
			request := bytes.Clone(w.data.Bytes())
			accepted := 0
			s, err := (Adapter{}).New(config.Inbound{Method: method}, cred, protocol.Handle{Stream: func(_ context.Context, id int64, conn net.Conn, target protocol.Destination) error {
				accepted++
				if id != 8 || target.IP != dst.Addr() || target.Port != dst.Port() || !conn.(interface{ HasInitialPayload() bool }).HasInitialPayload() {
					return errors.New("incorrect initial request")
				}
				data := make([]byte, len(initial))
				if _, err := io.ReadFull(conn, data); err != nil || !bytes.Equal(data, initial) {
					return errors.New("incorrect initial payload")
				}
				if conn.(interface{ HasInitialPayload() bool }).HasInitialPayload() {
					return errors.New("initial payload still pending")
				}
				_, err := conn.Write(reply)
				return err
			}})
			if err != nil {
				t.Fatal(err)
			}
			if s.Retire != nil {
				defer s.Retire()
			}
			if err = s.TCP(t.Context(), w); err != nil || w.writes != 3 {
				t.Fatal(err, w.writes)
			}
			data := make([]byte, len(reply))
			for i := 0; i < len(data); i += frame {
				if n, err := c.Read(data[i:]); err != nil || n != frame {
					t.Fatal(n, err)
				}
			}
			if !bytes.Equal(data, reply) {
				t.Fatal("incorrect response")
			}
			if size == 0 {
				for _, pos := range []int{0, len(request) - 1} {
					raw := new(handshakeWire)
					bad := bytes.Clone(request)
					bad[pos] ^= 1
					raw.data.Write(bad)
					if err = s.TCP(t.Context(), raw); err == nil || accepted != 1 {
						t.Fatal("invalid request accepted")
					}
				}
			}
		})
	}
}

func TestEarlyClose(t *testing.T) {
	client, err := (Adapter{}).Client(config.Proxy{Method: "aes-128-gcm", Password: "test"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.EarlyTCP(new(handshakeWire), netip.MustParseAddrPort("127.0.0.1:80"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); done <- err }()
	c.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked reader")
	}
}

func TestFrameCapacity(t *testing.T) {
	for _, size := range []int{2048, 4096, 16384, 32768, 65535} {
		for _, extra := range []int{16, frameOverhead, responseOverhead} {
			b := takeFrame(size + extra)
			if b.RawCap() != size+responseOverhead || len(b.Bytes()) != size+extra {
				t.Fatal(size, extra, b.RawCap())
			}
			b.Release()
		}
	}
}
