package shadowsocks

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/database64128/shadowsocks-go/ss2022"

	"mio/config"
	"mio/protocol"
)

type handshakeWire struct {
	net.Conn
	data bytes.Buffer
}

func (w *handshakeWire) Write(p []byte) (int, error) { return w.data.Write(p) }
func (w *handshakeWire) Read(p []byte) (int, error)  { return w.data.Read(p) }
func (w *handshakeWire) RemoteAddr() net.Addr        { return &net.TCPAddr{Port: 1000} }
func (w *handshakeWire) Close() error                { return nil }

func TestStream2022Admission(t *testing.T) {
	for _, method := range []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"} {
		t.Run(method, func(t *testing.T) {
			_, size := protocol.SS2022Method(method)
			key := func(n byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, size)) }
			dst := netip.MustParseAddrPort("[2001:db8::42]:443")
			var calls atomic.Int32
			s, err := newService2022(size, key(1), []int64{7, 8}, []string{key(2), key(3)}, protocol.Handle{Stream: func(_ context.Context, id int64, c net.Conn, d protocol.Destination) error {
				if id != 8 || d.IP != dst.Addr() || d.Port != dst.Port() {
					return errors.New("wrong user or address")
				}
				if _, ok := c.(interface{ CloseWrite() error }); !ok {
					return errors.New("missing half-close")
				}
				calls.Add(1)
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer s.retire()
			request := func(n byte) []byte {
				t.Helper()
				client, err := (Adapter{}).Client(config.Proxy{Method: method, Password: key(1) + ":" + key(n)})
				if err != nil {
					t.Fatal(err)
				}
				w := new(handshakeWire)
				if _, err = client.TCP(w, dst); err != nil {
					t.Fatal(err)
				}
				return w.data.Bytes()
			}
			serve := func(data []byte) error {
				w := new(handshakeWire)
				w.data.Write(data)
				return s.stream(t.Context(), w)
			}
			bad := request(3)
			bad[len(bad)-1] ^= 1
			for _, p := range [][]byte{bad, request(4), request(3)[:s.header-1]} {
				if err := serve(p); err == nil {
					t.Fatal("accepted invalid request")
				}
			}
			data := request(3)
			results := make(chan error, 16)
			for range cap(results) {
				go func() { results <- serve(data) }()
			}
			var accepted int
			for range cap(results) {
				if err := <-results; err == nil {
					accepted++
				} else if !errors.Is(err, ss2022.ErrRepeatedSalt) {
					t.Fatal(err)
				}
			}
			if accepted != 1 || calls.Load() != 1 {
				t.Fatal(accepted, calls.Load())
			}
		})
	}
}

func TestStream2022PartialReads(t *testing.T) {
	const method = "2022-blake3-aes-128-gcm"
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 16))
	s, err := newService2022(16, "", []int64{9}, []string{key}, protocol.Handle{Stream: func(_ context.Context, _ int64, c net.Conn, _ protocol.Destination) error {
		frame := make([]byte, 65535)
		if _, err := io.ReadFull(c, frame[:7]); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, frame[7:]); err != nil {
			return err
		}
		if _, err := c.Write(append(frame, frame...)); err != nil {
			return err
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.retire()
	client, err := (Adapter{}).Client(config.Proxy{Method: method, Password: key})
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	left.SetDeadline(time.Now().Add(4 * time.Second))
	right.SetDeadline(time.Now().Add(4 * time.Second))
	done := make(chan error, 1)
	go func() { defer left.Close(); done <- s.stream(t.Context(), left) }()
	c, err := client.TCP(right, netip.MustParseAddrPort("127.0.0.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{5, 9, 17}, 21845)
	if _, err = c.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(payload)*2)
	if _, err = io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reply, bytes.Repeat(payload, 2)) {
		t.Fatal("corrupt reply")
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestStream2022Burst(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 16))
	client, err := (Adapter{}).Client(config.Proxy{Method: "2022-blake3-aes-128-gcm", Password: key})
	if err != nil {
		t.Fatal(err)
	}
	w := new(handshakeWire)
	c, err := client.TCP(w, netip.MustParseAddrPort("127.0.0.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	payload := func(i int) []byte {
		size := 128
		if i == 1 {
			size = 2048
		}
		return bytes.Repeat([]byte{byte(i)}, size)
	}
	for i := range 40 {
		if _, err = c.Write(payload(i)); err != nil {
			t.Fatal(err)
		}
	}
	w.data.WriteByte(0)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	peer, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	raw, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	deadline := time.Now().Add(5 * time.Second)
	peer.SetDeadline(deadline)
	raw.SetDeadline(deadline)
	if _, err = w.data.WriteTo(peer); err != nil {
		t.Fatal(err)
	}
	if err = peer.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	s, err := newService2022(16, "", []int64{1}, []string{key}, protocol.Handle{Stream: func(_ context.Context, _ int64, conn net.Conn, _ protocol.Destination) error {
		stream := conn.(*stream2022)
		for i := range 40 {
			b, err := stream.ReadChunk()
			if err != nil {
				return err
			}
			match := bytes.Equal(b.Bytes(), payload(i))
			b.Release()
			if !match {
				return errors.New("invalid burst contents")
			}
			if i == 0 {
				if _, err := stream.Reader.Peek(len(stream.length)); err != nil {
					return err
				}
			}
			if yield := stream.YieldAfterChunk(true); i < 32 && yield != ((i+1)%8 == 0) {
				t.Fatalf("frame %d: yield = %t", i, yield)
			}
			if i < 32 && stream.DirectRead() != (i > 0 && i < 31) {
				t.Fatalf("frame %d: direct = %t", i, stream.DirectRead())
			}
		}
		if _, err := stream.ReadChunk(); err != io.ErrUnexpectedEOF {
			return errors.New("expected truncated frame header")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.retire()
	if err = s.stream(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
}

func TestStream2022BufferedChunks(t *testing.T) {
	const method = "2022-blake3-aes-256-gcm"
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	client, err := (Adapter{}).Client(config.Proxy{Method: method, Password: key})
	if err != nil {
		t.Fatal(err)
	}
	w := new(handshakeWire)
	c, err := client.TCP(w, netip.MustParseAddrPort("127.0.0.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if _, err = c.Write(bytes.Repeat([]byte{byte(i)}, 128)); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range []string{"complete", "partial", "corrupt"} {
		s, err := newService2022(32, "", []int64{1}, []string{key}, protocol.Handle{Stream: func(_ context.Context, _ int64, c net.Conn, _ protocol.Destination) error {
			stream := c.(protocol.StreamReader)
			for i := range 3 {
				b, err := stream.ReadChunk()
				if kind == "corrupt" && i == 2 {
					if b != nil || err == nil {
						return errors.New("accepted invalid frame")
					}
					return nil
				}
				if err != nil {
					return err
				}
				defer b.Release()
				if !bytes.Equal(b.Bytes(), bytes.Repeat([]byte{byte(i)}, 128)) {
					return errors.New("invalid frame contents")
				}
			}
			want := io.EOF
			if kind == "partial" {
				want = io.ErrUnexpectedEOF
			}
			if _, err := stream.ReadChunk(); err != want {
				return errors.New("incorrect end of stream")
			}
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer s.retire()
		input := new(handshakeWire)
		input.data.Write(w.data.Bytes())
		switch kind {
		case "partial":
			input.data.WriteByte(0)
		case "corrupt":
			input.data.Bytes()[input.data.Len()-1] ^= 1
		}
		if err = s.stream(t.Context(), input); err != nil {
			t.Fatal(err)
		}
	}
}
