package bittorrent

import (
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"mio/logging"
	"mio/protocol"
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
	r := &guardedReader{stream{Conn: c}}
	if src, ok := c.(protocol.StreamReader); ok {
		chunks := &guardedChunks{guardedReader: r, src: src}
		if w, ok := c.(protocol.BufferedStreamWriter); ok {
			return &guardedFrames{chunks, w}
		}
		return chunks
	}
	return r
}

type guardedChunks struct {
	*guardedReader
	src protocol.StreamReader
}

type guardedFrames struct {
	*guardedChunks
	protocol.BufferedStreamWriter
}

type prefixBuffer []byte

func (b prefixBuffer) Bytes() []byte { return b }
func (prefixBuffer) Release()        {}

func (c *guardedChunks) YieldAfterChunk(active bool) bool {
	p, ok := c.src.(interface{ YieldAfterChunk(bool) bool })
	return ok && p.YieldAfterChunk(active)
}

func (c *guardedChunks) ReadChunk() (protocol.Buffer, error) {
	if c.allowed.Load() {
		return c.src.ReadChunk()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.matched == len(handshake) {
		return nil, errBitTorrent
	}
	start := c.matched
	waiting := false
	for {
		b, err := c.src.ReadChunk()
		if b != nil && !c.matches(b.Bytes()) {
			c.allowed.Store(true)
			if c.matched == start {
				return b, err
			}
			data := make(prefixBuffer, c.matched-start+len(b.Bytes()))
			copy(data, handshake[start:c.matched])
			copy(data[c.matched-start:], b.Bytes())
			b.Release()
			return data, err
		}
		if b != nil {
			b.Release()
		}
		if c.matched == len(handshake) {
			return nil, errBitTorrent
		}
		if c.matched == start {
			return nil, err
		}
		if err != nil || b == nil {
			if waiting && os.IsTimeout(err) {
				err = nil
			}
			return prefixBuffer(handshake[start:c.matched]), err
		}
		if !waiting {
			if start > 0 || c.Conn.SetReadDeadline(time.Now().Add(prefixTimeout)) != nil {
				return prefixBuffer(handshake[start:c.matched]), nil
			}
			waiting = true
			defer c.Conn.SetReadDeadline(time.Time{})
		}
	}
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
