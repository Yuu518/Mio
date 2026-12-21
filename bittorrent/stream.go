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
	HandshakeSize = len(handshake)
	prefixTimeout = 300 * time.Millisecond
)

var errBitTorrent = logging.NewError("bittorrent", "BitTorrent handshake rejected")

type stream struct {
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

type guardedReader struct {
	net.Conn
	stream
}

func GuardReads(c net.Conn) net.Conn {
	r := &guardedReader{Conn: c}
	if src, ok := c.(protocol.StreamReader); ok {
		chunks := &guardedChunks{guardedReader: r, src: src}
		if w, ok := c.(protocol.BufferedStreamWriter); ok {
			return &guardedFrames{chunks, w}
		}
		if w, ok := c.(protocol.StreamWriter); ok {
			return &guardedStream{chunks, w}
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

type guardedStream struct {
	*guardedChunks
	protocol.StreamWriter
}

func (c *guardedChunks) PreferLargeBuffer() bool {
	p, ok := c.src.(interface{ PreferLargeBuffer() bool })
	return ok && p.PreferLargeBuffer()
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

type Prefix struct {
	stream
	write func([]byte) error
	abort func(error)
	timer *time.Timer
	err   error
}

func IsPrefix(data []byte) bool {
	n := min(len(data), len(handshake))
	return n > 0 && string(data[:n]) == handshake[:n]
}

func CheckInitial(data []byte) (bool, error) {
	if !IsPrefix(data) {
		return false, nil
	}
	if len(data) >= len(handshake) {
		return false, errBitTorrent
	}
	return true, nil
}

func NewPrefix(write func([]byte) error, abort func(error)) *Prefix {
	return &Prefix{write: write, abort: abort}
}

func (c *Prefix) Allowed() bool { return c.allowed.Load() }

func (c *Prefix) Forward(data []byte) (bool, error) {
	if c.allowed.Load() {
		return true, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return false, c.err
	}
	if c.allowed.Load() {
		return true, nil
	}
	first := c.matched == 0
	if !c.matches(data) {
		if err := c.flush(); err != nil {
			return false, err
		}
		c.allowed.Store(true)
		return true, nil
	}
	if c.matched == len(handshake) {
		if c.timer != nil {
			c.timer.Stop()
			c.timer = nil
		}
		c.err = errBitTorrent
		return false, c.err
	}
	if first && c.matched > 0 {
		c.timer = time.AfterFunc(prefixTimeout, func() {
			c.mu.Lock()
			if c.timer == nil {
				c.mu.Unlock()
				return
			}
			err := c.flush()
			c.mu.Unlock()
			if err != nil {
				c.abort(err)
			}
		})
	}
	return c.timer == nil, nil
}

func (c *Prefix) Flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.flush()
}

func (c *Prefix) flush() error {
	if c.timer == nil {
		return c.err
	}
	c.timer.Stop()
	c.timer = nil
	c.err = c.write([]byte(handshake[:c.matched]))
	return c.err
}

type guardedWriter struct {
	net.Conn
	prefix *Prefix
}

func GuardWrites(c net.Conn) net.Conn {
	p := NewPrefix(func(data []byte) error {
		n, err := c.Write(data)
		if err == nil && n != len(data) {
			return io.ErrShortWrite
		}
		return err
	}, func(error) { c.Close() })
	return &guardedWriter{c, p}
}

func (c *guardedWriter) Write(data []byte) (int, error) {
	forward, err := c.prefix.Forward(data)
	if err != nil {
		return 0, err
	}
	if !forward {
		return len(data), nil
	}
	return c.Conn.Write(data)
}

func (c *guardedWriter) Close() error {
	p := c.prefix
	if !p.Allowed() && p.mu.TryLock() {
		if p.timer != nil {
			c.Conn.SetWriteDeadline(time.Now().Add(prefixTimeout))
			p.flush()
		}
		p.mu.Unlock()
	}
	return c.Conn.Close()
}
