package tcpio

import (
	"io"
	"net"
)

var wrap func(*net.TCPConn) io.ReadWriter

func New(c net.Conn) io.ReadWriter {
	if t, ok := c.(*net.TCPConn); ok && wrap != nil {
		return wrap(t)
	}
	return c
}
