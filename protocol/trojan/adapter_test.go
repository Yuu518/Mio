package trojan

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"

	"mio/config"
	"mio/protocol"
)

func BenchmarkPacketRoundTrip(b *testing.B) {
	wire := new(packetWire)
	p := &packet{Conn: wire, reader: bufio.NewReaderSize(wire, 512)}
	data := make([]byte, 128)
	dst := "127.0.0.1:443"
	b.ReportAllocs()
	for b.Loop() {
		if _, err := p.WriteTo(data, dst); err != nil {
			b.Fatal(err)
		}
		if n, addr, err := p.ReadFrom(data); err != nil || n != len(data) || addr != dst {
			b.Fatal(n, addr, err)
		}
	}
}

type packetWire struct {
	net.Conn
	data   bytes.Buffer
	writes int
	reads  int
	limit  int
}

func (w *packetWire) Write(p []byte) (int, error) {
	w.writes++
	return w.data.Write(p)
}

func (w *packetWire) Read(p []byte) (int, error) {
	w.reads++
	if w.limit > 0 {
		p = p[:min(len(p), w.limit)]
	}
	return w.data.Read(p)
}

func TestHandshakePayload(t *testing.T) {
	const key = "test"
	client, err := (Adapter{}).Client(config.Proxy{Password: key})
	if err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddrPort("[2001:db8::1]:443")
	w := new(packetWire)
	if _, err := client.TCP(w, dst); err != nil {
		t.Fatal(err)
	}
	w.data.WriteString("hello")
	request := bytes.Clone(w.data.Bytes())
	h := protocol.Handle{Stream: func(ctx context.Context, id int64, c net.Conn, d protocol.Destination) error {
		if id != 1 || d.IP != dst.Addr() || d.Port != dst.Port() {
			t.Fatal(id, d)
		}
		var data [5]byte
		if _, err := io.ReadFull(c, data[:]); err != nil || string(data[:]) != "hello" {
			t.Fatal(data, err)
		}
		return nil
	}}
	s, err := (Adapter{}).New(config.Inbound{TLS: &config.TLS{}}, protocol.Credentials{Users: map[int64]protocol.Credential{1: {Key: key}}}, h)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.TCP(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	if w.reads != 1 {
		t.Fatal("reads for a complete handshake and payload", w.reads)
	}
	w.limit = 1
	w.data.Write(request)
	if err = s.TCP(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 56, 57, 58, len(request) - 6} {
		w.data.Reset()
		w.data.Write(request)
		w.data.Bytes()[i] ^= 1
		if err := s.TCP(t.Context(), w); err == nil {
			t.Fatal("invalid header accepted", i)
		}
	}
}

func TestPacketWrites(t *testing.T) {
	client, err := (Adapter{}).Client(config.Proxy{Password: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"127.0.0.1:53", "[2001:db8::1]:443"} {
		wire := new(packetWire)
		c, err := client.UDP(wire, netip.MustParseAddrPort(addr))
		if err != nil {
			t.Fatal(err)
		}
		wire.data.Reset()
		for _, size := range []int{1200, 8192, 65507, 32} {
			wire.writes = 0
			data := bytes.Repeat([]byte{byte(size + 1)}, size)
			n, err := c.Write(data)
			if err != nil || n != size || wire.writes != 1 {
				t.Fatal(addr, size, n, err, wire.writes)
			}
			got := make([]byte, size)
			if n, err = c.Read(got); err != nil || n != size || !bytes.Equal(got, data) || wire.data.Len() != 0 {
				t.Fatal(addr, size, n, err)
			}
		}
		if n, err := c.Write(make([]byte, 65536)); err != io.ErrShortBuffer || n != 0 || wire.data.Len() != 0 {
			t.Fatal(n, err)
		}
	}
}

func TestPacketDestinations(t *testing.T) {
	w := &packetWire{limit: 1}
	c := &packet{Conn: w, reader: bufio.NewReaderSize(w, 512)}
	targets := []string{"127.0.0.1:53", "127.0.0.1:53", "[2001:db8::1]:443", "example.org:8080", "127.0.0.1:80"}
	for i, dst := range targets {
		if _, err := c.WriteTo([]byte{byte(i)}, dst); err != nil {
			t.Fatal(err)
		}
	}
	var data [1]byte
	for i, dst := range targets {
		if n, addr, err := c.ReadFrom(data[:]); err != nil || n != 1 || addr != dst || data[0] != byte(i) {
			t.Fatal(n, addr, data, err)
		}
	}
	for _, frame := range []string{"\x04\x01", "\x01\x7f\x00\x00\x01\x00\x50\x00\x01\rX", "\x01\x7f\x00\x00\x01\x00\x50\x00\x02\r\n"} {
		w.data.Reset()
		w.data.WriteString(frame)
		c.reader.Reset(w)
		if _, _, err := c.ReadFrom(data[:]); err == nil {
			t.Fatal("invalid packet accepted")
		}
	}
}

func TestBufferedStreamReclaimsReaderAndUnwrapsTCP(t *testing.T) {
	const key = "trojan-unwrap"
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
	client, err := (Adapter{}).Client(config.Proxy{Password: key})
	if err != nil {
		t.Fatal(err)
	}
	var handshake bytes.Buffer
	w := &packetWire{}
	if _, err = client.TCP(w, netip.MustParseAddrPort("127.0.0.1:8080")); err != nil {
		t.Fatal(err)
	}
	handshake.Write(w.data.Bytes())
	handshake.WriteString("early")
	if _, err = peer.Write(handshake.Bytes()); err != nil {
		t.Fatal(err)
	}
	s, err := (Adapter{}).New(config.Inbound{TLS: &config.TLS{}}, protocol.Credentials{Users: map[int64]protocol.Credential{1: {Key: key}}}, protocol.Handle{
		Stream: func(_ context.Context, _ int64, c net.Conn, _ protocol.Destination) error {
			bs, ok := c.(*bufferedStream)
			if !ok || !bs.HasInitialPayload() || string(bs.InitialPayload()) != "early" {
				t.Fatal("expected initial payload on bufferedStream")
			}
			if bs.ReadTCPConn() != nil {
				t.Fatal("ReadTCPConn unwrapped before buffered bytes drained")
			}
			if bs.WriteTCPConn() != raw.(*net.TCPConn) {
				t.Fatal("WriteTCPConn did not unwrap raw TCPConn")
			}
			var buf [5]byte
			if _, err := io.ReadFull(bs, buf[:]); err != nil || string(buf[:]) != "early" {
				t.Fatal(err, string(buf[:]))
			}
			if bs.HasInitialPayload() || bs.reader != nil || bs.ReadTCPConn() != raw.(*net.TCPConn) {
				t.Fatal("buffered reader not reclaimed or ReadTCPConn not exposed after drain")
			}
			if _, err := peer.Write([]byte("after")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(bs, buf[:]); err != nil || string(buf[:]) != "after" {
				t.Fatal(err, string(buf[:]))
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.TCP(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
}
