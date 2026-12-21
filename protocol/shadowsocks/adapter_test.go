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

	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"

	"mio/accounting"
	"mio/config"
	"mio/protocol"
	"mio/relay"
)

type splitConn struct{ net.Conn }

type countedConn struct {
	net.Conn
	reads int
}

func (c *countedConn) Read(b []byte) (int, error) {
	c.reads++
	return c.Conn.Read(b)
}

func TestSmallUploadReads(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"} {
		t.Run(method, func(t *testing.T) {
			testSmallUploadReads(t, method)
		})
	}
}

func testSmallUploadReads(t *testing.T, method string) {
	_, size := protocol.SS2022Method(method)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, max(16, size)))
	password := key
	var serverKey string
	if size > 0 {
		serverKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, size))
		password = serverKey + ":" + key
	}
	in := config.Inbound{Protocol: "shadowsocks", Method: method, Users: []config.User{{ID: 7}}}
	cred := protocol.Credentials{ServerKey: serverKey, Users: map[int64]protocol.Credential{7: {Key: key}}}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	left.SetDeadline(time.Now().Add(3 * time.Second))
	right.SetDeadline(time.Now().Add(3 * time.Second))
	raw := &countedConn{Conn: left}
	payload := bytes.Repeat([]byte{42}, 1024)
	handle := protocol.Handle{Stream: func(_ context.Context, id int64, c net.Conn, _ protocol.Destination) error {
		if id != 7 {
			return errors.New("wrong user")
		}
		start := raw.reads
		data := make([]byte, len(payload))
		if _, err := io.ReadFull(c, data); err != nil {
			return err
		}
		if !bytes.Equal(data, payload) || raw.reads-start != 1 {
			t.Errorf("small frame required %d reads", raw.reads-start)
		}
		return nil
	}}
	s, err := (Adapter{}).New(in, cred, handle)
	if err != nil {
		t.Fatal(err)
	}
	if s.Retire != nil {
		defer s.Retire()
	}
	client, err := (Adapter{}).Client(config.Proxy{Method: method, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.TCP(t.Context(), raw) }()
	c, err := client.TCP(right, netip.MustParseAddrPort("127.0.0.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func (c splitConn) Read(b []byte) (int, error) {
	return c.Conn.Read(b[:min(3, len(b))])
}

func TestInitialPayloadAndChunks(t *testing.T) {
	t.Run("whole", func(t *testing.T) { testInitialPayloadAndChunks(t, 0) })
	t.Run("partial", func(t *testing.T) { testInitialPayloadAndChunks(t, 7) })
}

func testInitialPayloadAndChunks(t *testing.T, prefixSize int) {
	const method = "2022-blake3-aes-256-gcm"
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	serverKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	in := config.Inbound{Method: method}
	cred := protocol.Credentials{ServerKey: serverKey, Users: map[int64]protocol.Credential{
		3: {Key: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))},
		7: {Key: key},
	}}
	first := bytes.Repeat([]byte{5}, 64)
	next := bytes.Repeat([]byte{6}, 65535)
	last := bytes.Repeat([]byte{7}, 1024)
	h := protocol.Handle{Stream: func(_ context.Context, id int64, c net.Conn, d protocol.Destination) error {
		if id != 7 || d.Domain != "example.org" || d.Port != 443 {
			return errors.New("wrong identity or target")
		}
		if _, err := c.Write([]byte{1}); err != nil {
			return err
		}
		reader, ok := c.(protocol.StreamReader)
		if !ok {
			return errors.New("missing frame reader")
		}
		for _, want := range [][]byte{first, next} {
			prefix := make([]byte, prefixSize)
			if _, err := io.ReadFull(c, prefix); err != nil || !bytes.Equal(prefix, want[:prefixSize]) {
				return errors.New("wrong frame prefix")
			}
			b, err := reader.ReadChunk()
			if err != nil {
				return err
			}
			match := bytes.Equal(b.Bytes(), want[prefixSize:])
			b.Release()
			if !match {
				return errors.New("wrong frame contents")
			}
		}
		var data [2048]byte
		if n, err := c.Read(data[:]); err != nil || !bytes.Equal(data[:n], last) {
			return errors.New("wrong final frame")
		}
		return nil
	}}
	server, err := (Adapter{}).New(in, cred, h)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Retire()
	m, err := ss.NewWithPassword(method, serverKey+":"+key, nil)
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
		err := server.TCP(t.Context(), splitConn{left})
		left.Close()
		done <- err
	}()
	c := m.DialEarlyConn(right, M.ParseSocksaddr("example.org:443"))
	if _, err = c.Write(first); err != nil {
		t.Fatal(err)
	}
	var answer [1]byte
	if _, err = io.ReadFull(c, answer[:]); err != nil || answer[0] != 1 {
		t.Fatal(answer, err)
	}
	_, writeErr := c.Write(next)
	if writeErr == nil {
		_, writeErr = c.Write(last)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if writeErr != nil {
		t.Fatal(writeErr)
	}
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
				return buffers.Transfer(ctx, c, remote, &counter, &relay.Bandwidth{}, time.Second, time.Second, server.TCPFrameSize, true, &relay.Totals{})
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
			warmup := 512 << 10
			if tc.frame == 65535 {
				warmup = 2 * (32 << 10)
			}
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
