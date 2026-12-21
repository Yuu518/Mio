package singbridge

import (
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"

	"mio/protocol"
)

type cachedStream struct {
	net.Conn
	mu      sync.Mutex
	buf     *buf.Buffer
	drained atomic.Bool
}

func (c *cachedStream) Read(p []byte) (int, error) {
	if !c.drained.Load() {
		c.mu.Lock()
		if c.buf != nil {
			n, _ := c.buf.Read(p)
			if c.buf.IsEmpty() {
				c.buf.Release()
				c.buf = nil
				c.drained.Store(true)
			}
			c.mu.Unlock()
			if n > 0 || len(p) == 0 {
				return n, nil
			}
		} else {
			c.mu.Unlock()
		}
	}
	return c.Conn.Read(p)
}

func (c *cachedStream) Close() error {
	if !c.drained.Load() {
		c.mu.Lock()
		if c.buf != nil {
			c.buf.Release()
			c.buf = nil
			c.drained.Store(true)
		}
		c.mu.Unlock()
	}
	return c.Conn.Close()
}

func (c *cachedStream) ReadTCPConn() *net.TCPConn {
	if !c.drained.Load() {
		return nil
	}
	tcp, _ := c.Conn.(*net.TCPConn)
	return tcp
}

func (c *cachedStream) WriteTCPConn() *net.TCPConn {
	tcp, _ := c.Conn.(*net.TCPConn)
	return tcp
}

func (c *cachedStream) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

type ChunkReader struct{ reader N.ReadWaiter }

func NewChunkReader(c net.Conn) (ChunkReader, bool) {
	reader, ok := c.(N.ReadWaiter)
	if !ok || reader.InitializeReadWaiter(N.ReadWaitOptions{}) {
		return ChunkReader{}, false
	}
	return ChunkReader{reader}, true
}

func (r ChunkReader) ReadChunk() (protocol.Buffer, error) {
	b, err := r.reader.WaitReadBuffer()
	if b == nil {
		return nil, err
	}
	return b, err
}

type largeBufferStream struct{ net.Conn }

type chunkStream struct {
	largeBufferStream
	ChunkReader
}

func (s *chunkStream) PrepareWrite(data []byte) ([]byte, func([]byte) (int, error)) {
	writer, ok := s.Conn.(N.ExtendedWriter)
	if !ok {
		return data, s.Write
	}
	front, rear := N.CalculateFrontHeadroom(s.Conn), N.CalculateRearHeadroom(s.Conn)
	if front+rear >= len(data) {
		return data, s.Write
	}
	b := buf.With(data)
	return data[front : len(data)-rear], func(p []byte) (int, error) {
		b.Resize(front, len(p))
		if err := writer.WriteBuffer(b); err != nil {
			return 0, err
		}
		return len(p), nil
	}
}

func (largeBufferStream) PreferLargeBuffer() bool { return true }

func (s largeBufferStream) CloseWrite() error {
	if w, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

func LargeBufferConnected(local, remote net.Conn) (net.Conn, error) {
	c, err := Connected(local, remote)
	if err != nil {
		return nil, err
	}
	if reader, ok := NewChunkReader(c); ok {
		return &chunkStream{largeBufferStream{c}, reader}, nil
	}
	return largeBufferStream{c}, nil
}
