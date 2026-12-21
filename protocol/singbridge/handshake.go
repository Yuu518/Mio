package singbridge

import (
	"bufio"
	"net"
)

type BufferedConn struct {
	net.Conn
	Reader *bufio.Reader
	burst  int
}

func NewFrameConn(c net.Conn) *BufferedConn {
	return &BufferedConn{Conn: c, Reader: bufio.NewReaderSize(c, 2048)}
}

func (c *BufferedConn) HasInitialPayload() bool { return c.Reader.Buffered() > 0 }

func (c *BufferedConn) YieldAfterFrame(active bool, headerSize int) bool {
	if !active {
		c.burst = 0
		return false
	}
	if c.burst == 0 && c.Reader.Buffered() >= headerSize {
		if _, ok := c.Conn.(*net.TCPConn); ok {
			c.burst = 32
		}
	}
	if c.burst > 0 {
		c.burst--
	}
	return c.burst%8 == 0
}

func (c *BufferedConn) DirectRead() bool {
	return c.burst > 0 && c.Reader.Buffered() == 0
}

func (c *BufferedConn) Read(p []byte) (int, error) {
	if c.DirectRead() {
		return c.Conn.Read(p)
	}
	return c.Reader.Read(p)
}

func (c *BufferedConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}
