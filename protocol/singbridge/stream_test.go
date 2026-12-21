package singbridge

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"

	"mio/protocol"
)

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.Accept()
	if err != nil {
		a.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

func TestConnectedCachedTCP(t *testing.T) {
	peer, serverTCP := tcpPair(t)
	peer.SetDeadline(time.Now().Add(3 * time.Second))
	serverTCP.SetDeadline(time.Now().Add(3 * time.Second))

	initial := buf.As([]byte("pipelined")).ToOwned()
	cached := bufio.NewCachedConn(serverTCP, initial)
	initial.Release()

	c, err := Connected(cached, serverTCP)
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := c.(protocol.TCPReader)
	tw, ok2 := c.(protocol.TCPWriter)
	if !ok || !ok2 || tr.ReadTCPConn() != nil || tw.WriteTCPConn() != serverTCP {
		t.Fatal("unexpected TCP unwrap state before drain")
	}
	if _, err = peer.Write([]byte("-live")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 9)
	if _, err = io.ReadFull(c, got); err != nil || string(got) != "pipelined" {
		t.Fatal(err, string(got))
	}
	if tr.ReadTCPConn() != serverTCP {
		t.Fatal("ReadTCPConn did not expose TCPConn after drain")
	}
	live := make([]byte, 5)
	if _, err = io.ReadFull(c, live); err != nil || string(live) != "-live" {
		t.Fatal(err, string(live))
	}
	if err = c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatal("CloseWrite did not send FIN", n, err)
	}
}

type uploadReader struct {
	net.Conn
	next     *buf.Buffer
	needCopy bool
	ready    bool
}

func (r *uploadReader) HandshakeSuccess() error {
	r.ready = true
	return nil
}

func (r *uploadReader) InitializeReadWaiter(N.ReadWaitOptions) bool {
	return r.needCopy || !r.ready
}

func (r *uploadReader) WaitReadBuffer() (*buf.Buffer, error) {
	b := r.next
	r.next = nil
	return b, io.EOF
}

type framedConn struct {
	*uploadReader
	data []byte
}

func (c *framedConn) FrontHeadroom() int { return 7 }
func (c *framedConn) WriteBuffer(b *buf.Buffer) error {
	defer b.Release()
	clear(b.ExtendHeader(7))
	c.data = b.Bytes()
	return nil
}

func TestConnectedFrameReuse(t *testing.T) {
	raw := &framedConn{uploadReader: &uploadReader{}}
	c, err := LargeBufferConnected(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	writer, ok := c.(protocol.StreamWriter)
	if !ok {
		t.Fatal("missing frame writer")
	}
	storage := make([]byte, 64)
	data, write := writer.PrepareWrite(storage)
	if len(data) != len(storage)-7 {
		t.Fatal(len(data))
	}
	for _, value := range []string{"first frame", "second"} {
		n := copy(data, value)
		if sent, err := write(data[:n]); sent != n || err != nil {
			t.Fatal(sent, err)
		}
		if len(raw.data) != n+7 || &raw.data[0] != &storage[0] || string(raw.data[7:]) != value {
			t.Fatal("frame does not reuse relay storage")
		}
	}
}

func TestConnectedUploadChunks(t *testing.T) {
	_, tcp := tcpPair(t)
	b := buf.As([]byte("payload")).ToOwned()
	defer b.Release()
	raw := &uploadReader{Conn: tcp, next: b}
	c, err := LargeBufferConnected(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	reader, ok := c.(protocol.StreamReader)
	if !ok {
		t.Fatal("missing upload reader")
	}
	if got, err := reader.ReadChunk(); got != b || err != io.EOF {
		t.Fatal(got, err)
	}
	if got, err := reader.ReadChunk(); got != nil || err != io.EOF {
		t.Fatal(got, err)
	}
	raw.needCopy = true
	c, err = LargeBufferConnected(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.(protocol.StreamReader); ok {
		t.Fatal("unexpected reader requiring a copy")
	}
}

type unknownConnWrapper struct{ net.Conn }

func TestConnectedUnknownWrapperDoesNotExposeTCP(t *testing.T) {
	_, serverTCP := tcpPair(t)
	wrapped := &unknownConnWrapper{Conn: serverTCP}
	c, err := Connected(wrapped, serverTCP)
	if err != nil {
		t.Fatal(err)
	}
	if c != wrapped {
		t.Fatal("unexpected unwrap of unknown wrapper")
	}
	if _, ok := c.(*net.TCPConn); ok {
		t.Fatal("unknown wrapper exposed *net.TCPConn directly")
	}
	if tr, ok := c.(protocol.TCPReader); ok && tr.ReadTCPConn() != nil {
		t.Fatal("unknown wrapper exposed ReadTCPConn")
	}
	if tw, ok := c.(protocol.TCPWriter); ok && tw.WriteTCPConn() != nil {
		t.Fatal("unknown wrapper exposed WriteTCPConn")
	}

	initial := buf.As([]byte("cached")).ToOwned()
	cached := bufio.NewCachedConn(wrapped, initial)
	initial.Release()
	c2, err := Connected(cached, serverTCP)
	if err != nil {
		t.Fatal(err)
	}
	if c2 != cached {
		t.Fatal("cached unknown wrapper should not take TCP cachedStream path")
	}
	if _, ok := c2.(*net.TCPConn); ok {
		t.Fatal("cached unknown wrapper exposed *net.TCPConn directly")
	}
	if tr, ok := c2.(protocol.TCPReader); ok && tr.ReadTCPConn() != nil {
		t.Fatal("cached unknown wrapper exposed ReadTCPConn")
	}
	if tw, ok := c2.(protocol.TCPWriter); ok && tw.WriteTCPConn() != nil {
		t.Fatal("cached unknown wrapper exposed WriteTCPConn")
	}
}
