package bittorrent

import (
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"mio/logging"
)

const (
	handshake     = "\x13BitTorrent protocol"
	prefixTimeout = 300 * time.Millisecond
)

var errBitTorrent = logging.NewError("bittorrent", "BitTorrent handshake rejected")

type stream struct {
	net.Conn
	mu      sync.Mutex
	allowed atomic.Bool
	matched int
}

func (s *stream) matches(data []byte) bool {
	n := min(len(data), len(handshake)-s.matched)
	if string(data[:n]) != handshake[s.matched:s.matched+n] {
		return false
	}
	s.matched += n
	return true
}

type guardedReader struct{ stream }

func GuardReads(c net.Conn) net.Conn {
	return &guardedReader{stream{Conn: c}}
}

func (c *guardedReader) Read(p []byte) (int, error) {
	if c.allowed.Load() {
		return c.Conn.Read(p)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.allowed.Load() {
		return c.Conn.Read(p)
	}
	if c.matched == len(handshake) {
		return 0, errBitTorrent
	}
	n := 0
	waiting := false
	for {
		read, err := c.Conn.Read(p[n:])
		if !c.matches(p[n : n+read]) {
			c.allowed.Store(true)
			return n + read, err
		}
		n += read
		if c.matched == len(handshake) {
			return 0, errBitTorrent
		}
		if err != nil || read == 0 || n == len(p) {
			if waiting && os.IsTimeout(err) {
				err = nil
			}
			return n, err
		}
		if !waiting {
			if c.matched > n || c.Conn.SetReadDeadline(time.Now().Add(prefixTimeout)) != nil {
				return n, nil
			}
			waiting = true
			defer c.Conn.SetReadDeadline(time.Time{})
		}
	}
}

func (c *guardedReader) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

type guardedWriter struct {
	stream
	timer *time.Timer
}

func GuardWrites(c net.Conn) net.Conn {
	return &guardedWriter{stream: stream{Conn: c}}
}

func (c *guardedWriter) Write(data []byte) (int, error) {
	if c.allowed.Load() {
		return c.Conn.Write(data)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.allowed.Load() {
		return c.Conn.Write(data)
	}
	first := c.matched == 0
	if !c.matches(data) {
		if err := c.flush(); err != nil {
			return 0, err
		}
		c.allowed.Store(true)
		return c.Conn.Write(data)
	}
	if c.matched == len(handshake) {
		if c.timer != nil {
			c.timer.Stop()
			c.timer = nil
		}
		return 0, errBitTorrent
	}
	if first && c.matched > 0 {
		c.timer = time.AfterFunc(prefixTimeout, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if err := c.flush(); err != nil {
				c.Conn.Close()
			}
		})
	}
	if c.timer == nil {
		return c.Conn.Write(data)
	}
	return len(data), nil
}

func (c *guardedWriter) flush() error {
	if c.timer == nil {
		return nil
	}
	c.timer.Stop()
	c.timer = nil
	_, err := io.WriteString(c.Conn, handshake[:c.matched])
	return err
}

func (c *guardedWriter) Close() error {
	if !c.allowed.Load() && c.mu.TryLock() {
		if c.timer != nil {
			c.Conn.SetWriteDeadline(time.Now().Add(prefixTimeout))
			c.flush()
		}
		c.mu.Unlock()
	}
	return c.Conn.Close()
}
