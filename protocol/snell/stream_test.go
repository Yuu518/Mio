package snell

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"

	"mio/protocol"
	"mio/protocol/singbridge"
)

type chunkConn struct {
	net.Conn
	copy, closed bool
}

func (c *chunkConn) InitializeReadWaiter(N.ReadWaitOptions) bool { return c.copy }
func (c *chunkConn) WaitReadBuffer() (*buf.Buffer, error)        { return nil, io.EOF }
func (c *chunkConn) CloseWrite() error {
	c.closed = true
	return nil
}

func TestBufferedStream(t *testing.T) {
	raw := &chunkConn{copy: true}
	c, err := buffered(raw, nil)
	if err != nil || c != raw {
		t.Fatal("reader requiring a copy must keep the original connection", err)
	}
	raw.copy = false
	c, err = buffered(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := c.(protocol.StreamReader).ReadChunk(); b != nil || err != io.EOF {
		t.Fatal(b, err)
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil || !raw.closed {
		t.Fatal("missing half-close", err)
	}
}

func TestRecordSchedule(t *testing.T) {
	for _, shaped := range []bool{true, false} {
		input := singbridge.NewFrameConn(&net.TCPConn{})
		input.Reader.Reset(bytes.NewReader(make([]byte, 128)))
		if _, err := input.Reader.Peek(128); err != nil {
			t.Fatal(err)
		}
		s := &recordStream{bufferedStream: &bufferedStream{input: input}, shaped: shaped}
		if s.YieldAfterChunk(true) != shaped || input.DirectRead() {
			t.Fatal("unexpected scheduling with pending records")
		}
		input.Reader.Discard(128)
		if !input.DirectRead() || s.YieldAfterChunk(false) || input.DirectRead() {
			t.Fatal("inactive stream retained the burst window")
		}
		if !s.YieldAfterChunk(true) {
			t.Fatal("missing yield for a single record")
		}
	}
}

type uploadSource struct {
	net.Conn
	data *bytes.Reader
}

func (s *uploadSource) Read(p []byte) (int, error) { return s.data.Read(p) }

func TestUnshapedReads(t *testing.T) {
	data := bytes.Repeat([]byte{3, 5, 7, 11, 13}, 1000)
	input := singbridge.NewFrameConn(&uploadSource{data: bytes.NewReader(data)})
	r := newUnshapedReader(input)
	got := make([]byte, len(data))
	if _, err := io.ReadFull(r, got[:4096]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(r, got[4096:4119]); err != nil || input.Reader.Buffered() != 0 {
		t.Fatal("unexpected read ahead after large frame", err)
	}
	if _, err := io.ReadFull(r, got[4119:4142]); err != nil || input.Reader.Buffered() == 0 {
		t.Fatal("small frame buffering not restored", err)
	}
	if _, err := io.ReadFull(r, got[4142:]); err != nil || !bytes.Equal(data, got) {
		t.Fatal("buffered data lost", err)
	}
}
