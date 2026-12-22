package shadowsocks

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"github.com/database64128/shadowsocks-go/ss2022"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	ss "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/zeebo/blake3"

	"mio/adapter"
	"mio/common/tcpio"
	"mio/protocol/singbridge"
)

var identityKeys = sync.Pool{New: func() any {
	return blake3.NewDeriveKey("shadowsocks 2022 identity subkey")
}}

var sessionKeys = sync.Pool{New: func() any {
	return blake3.NewDeriveKey("shadowsocks 2022 session subkey")
}}

func deriveBlock(pool *sync.Pool, key, salt []byte) (cipher.Block, error) {
	h := pool.Get().(*blake3.Hasher)
	h.Reset()
	h.Write(key)
	h.Write(salt)
	var out [32]byte
	h.Sum(out[:0])
	h.Reset()
	var zero [64]byte
	h.Write(zero[:])
	pool.Put(h)
	block, err := aes.NewCipher(out[:len(key)])
	clear(out[:])
	return block, err
}

func streamCipher(key, salt []byte) (*ss2022.ShadowStreamCipher, error) {
	block, err := deriveBlock(&sessionKeys, key, salt)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return ss2022.NewShadowStreamCipher(aead), nil
}

var readers = sync.Pool{New: func() any { return bufio.NewReaderSize(nil, smallFrameSize+frameOverhead) }}

func streamInput(c net.Conn, source io.Reader) *singbridge.BufferedConn {
	r := readers.Get().(*bufio.Reader)
	r.Reset(source)
	return &singbridge.BufferedConn{Conn: c, Reader: r}
}

func releaseInput(c *singbridge.BufferedConn) {
	c.Reader.Reset(nil)
	readers.Put(c.Reader)
}

func (s *service2022) stream(ctx context.Context, c net.Conn) error {
	bulk := tcpio.New(c)
	input := streamInput(c, bulk)
	defer releaseInput(input)
	header, err := input.Reader.Peek(s.header)
	if err != nil {
		return err
	}
	stream := &stream2022{BufferedConn: input, key: s.key, bulk: bulk}
	salt := stream.salt[:len(s.key)]
	copy(salt, header)
	if s.salts.TryContains(stream.salt) {
		return ss2022.ErrRepeatedSalt
	}
	header = header[len(salt):]
	id := s.single
	if id == 0 {
		block, err := deriveBlock(&identityKeys, s.key, salt)
		if err != nil {
			return err
		}
		var hash [ss2022.IdentityHeaderLength]byte
		block.Decrypt(hash[:], header[:len(hash)])
		user, ok := s.codec.LookupUser(hash)
		if !ok {
			return ss2022.ErrIdentityHeaderUserPSKNotFound
		}
		id, err = s.user(user.Name)
		if err != nil {
			return err
		}
		stream.key = user.PSK
		header = header[len(hash):]
	}
	stream.reader, err = streamCipher(stream.key, salt)
	if err != nil {
		return err
	}
	fixed, err := stream.reader.DecryptInPlace(header)
	if err != nil {
		return err
	}
	now := time.Now()
	size, err := ss2022.ParseTCPRequestFixedLengthHeader(fixed, now)
	if err != nil {
		return err
	}
	if !s.salts.Add(now, stream.salt) {
		return ss2022.ErrRepeatedSalt
	}
	input.Reader.Discard(s.header)
	defer stream.releasePending()
	var data []byte
	n := size + shadowaead.Overhead
	if n <= ss.MaxPaddingLength && input.Reader.Buffered() >= n {
		chunk, _ := input.Reader.Peek(n)
		data, err = stream.reader.DecryptInPlace(chunk)
	} else {
		stream.pending, err = stream.readPayload(size, nil)
		if err == nil {
			data = stream.pending.Bytes()
		}
	}
	if err != nil {
		return err
	}
	addr, payload, err := ss2022.ParseTCPRequestVariableLengthHeader(data)
	if err != nil {
		return err
	}
	if stream.pending == nil {
		if len(payload) > 0 {
			stream.pending = takeFrame(len(payload))
			copy(stream.pending.data, payload)
		}
		input.Reader.Discard(n)
	} else if len(payload) == 0 {
		stream.releasePending()
	} else {
		stream.pending.pos = size - len(payload)
	}
	dst := M.Socksaddr{Port: addr.Port()}
	if addr.IsIP() {
		dst.Addr = addr.IP().Unmap()
	} else {
		dst = M.ParseSocksaddrHostPort(addr.Domain(), dst.Port)
	}
	h := singbridge.Handler{Handle: s.handle}
	return h.AuthenticatedStream(ctx, id, stream, dst)
}

type stream2022 struct {
	*singbridge.BufferedConn
	frameReader
	bulk           io.ReadWriter
	key            []byte
	salt           [32]byte
	reader, writer *ss2022.ShadowStreamCipher
	length         [2 + shadowaead.Overhead]byte
	next           [64]byte
	nextPos        int
	nextEnd        int
	pendingSize    int
	writeMu        sync.Mutex
}

type frameReader struct {
	pending *frame2022
}

type frame2022 struct {
	data []byte
	pool *sync.Pool
	pos  int
}

func framePool(size int) *sync.Pool {
	pool := new(sync.Pool)
	pool.New = func() any { return &frame2022{data: make([]byte, size), pool: pool} }
	return pool
}

const (
	smallFrameSize   = 2048
	frameOverhead    = 2 + 2*shadowaead.Overhead
	responseOverhead = 32 + ss2022.TCPResponseHeaderMaxLength + 2*shadowaead.Overhead
)

var smallFrames = framePool(smallFrameSize + responseOverhead)
var shortFrames = framePool(4096 + responseOverhead)
var mediumFrames = framePool(16384 + responseOverhead)
var relayFrames = framePool(32768 + responseOverhead)
var largeFrames = framePool(ss.MaxPacketSize + responseOverhead)

func takeFrame(size int) *frame2022 {
	p := smallFrames
	switch {
	case size > 32768+responseOverhead:
		p = largeFrames
	case size > 16384+responseOverhead:
		p = relayFrames
	case size > 4096+responseOverhead:
		p = mediumFrames
	case size > smallFrameSize+responseOverhead:
		p = shortFrames
	}
	f := p.Get().(*frame2022)
	f.data = f.data[:size]
	return f
}

func (f *frame2022) Bytes() []byte { return f.data[f.pos:] }
func (f *frame2022) RawCap() int   { return cap(f.data) }
func (f *frame2022) AppendTail(p []byte) bool {
	if len(p) > frameOverhead || len(p) > cap(f.data)-len(f.data) {
		return false
	}
	f.data = append(f.data, p...)
	return true
}

func (f *frame2022) Release() {
	f.pos = 0
	f.pool.Put(f)
}

func (c *frameReader) releasePending() {
	if c.pending != nil {
		c.pending.Release()
		c.pending = nil
	}
}

func (c *stream2022) wireBuffered() int {
	return (c.nextEnd - c.nextPos) + c.Reader.Buffered()
}

func (c *stream2022) readWireFull(p []byte) error {
	if c.nextEnd-c.nextPos >= len(p) {
		copy(p, c.next[c.nextPos:c.nextPos+len(p)])
		c.nextPos += len(p)
		if c.nextPos == c.nextEnd {
			c.nextPos, c.nextEnd = 0, 0
		}
		return nil
	}
	got := 0
	if c.nextPos < c.nextEnd {
		got = copy(p, c.next[c.nextPos:c.nextEnd])
		c.nextPos, c.nextEnd = 0, 0
	}
	_, err := io.ReadFull(c.BufferedConn, p[got:])
	if err == io.EOF && got > 0 {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (c *stream2022) readPayloadAhead(dst []byte, n int) error {
	got := 0
	if c.nextPos < c.nextEnd {
		got = copy(dst[:n], c.next[c.nextPos:c.nextEnd])
		c.nextPos += got
		if c.nextPos == c.nextEnd {
			c.nextPos, c.nextEnd = 0, 0
		}
		if got == n {
			return nil
		}
	}
	if buffered := c.Reader.Buffered(); buffered > 0 {
		chunk, _ := c.Reader.Peek(min(buffered, n-got))
		copied := copy(dst[got:n], chunk)
		c.Reader.Discard(copied)
		got += copied
		if got == n {
			return nil
		}
	}
	buf := dst[:n+len(c.next)]
	for got < n {
		r, err := c.bulk.Read(buf[got:])
		got += r
		if got >= n {
			break
		}
		if err != nil {
			if err == io.EOF && got > 0 {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	if got > n {
		c.nextPos = 0
		c.nextEnd = copy(c.next[:], buf[n:got])
	}
	return nil
}

func (c *stream2022) readPayload(size int, dst []byte) (*frame2022, error) {
	n := size + shadowaead.Overhead
	buffered := c.nextPos == c.nextEnd && c.Reader.Buffered() >= n
	var frame *frame2022
	if dst == nil || len(dst) < size || !buffered && len(dst) < n {
		frame = takeFrame(n)
		dst = frame.data
		frame.data = frame.data[:size]
	}
	var err error
	if buffered {
		data, _ := c.Reader.Peek(n)
		_, err = c.reader.DecryptTo(dst, data)
		c.Reader.Discard(n)
	} else if frame != nil && cap(dst) >= n+len(c.next) {
		if err = c.readPayloadAhead(dst, n); err == nil {
			_, err = c.reader.DecryptInPlace(dst[:n])
		}
	} else if err = c.readWireFull(dst[:n]); err == nil {
		_, err = c.reader.DecryptInPlace(dst[:n])
	}
	if err != nil {
		if frame != nil {
			frame.Release()
		}
		return nil, err
	}
	return frame, nil
}

func (c *stream2022) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.pending == nil {
		size, err := c.nextLength()
		if err != nil {
			return 0, err
		}
		c.pending, err = c.readPayload(size, p)
		if err != nil {
			return 0, err
		}
		if c.pending == nil {
			return size, nil
		}
	}
	n := copy(p, c.pending.Bytes())
	c.DiscardInitialPayload(n)
	return n, nil
}

func (c *stream2022) ReadChunk() (adapter.Buffer, error) {
	if c.pending != nil {
		frame := c.pending
		c.pending = nil
		return frame, nil
	}
	size, err := c.nextLength()
	if err != nil {
		return nil, err
	}
	b, err := c.readPayload(size, nil)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func (c *stream2022) TryReadChunk() (adapter.Buffer, error) {
	if c.pending != nil {
		frame := c.pending
		c.pending = nil
		return frame, nil
	}
	if c.pendingSize == 0 {
		if c.wireBuffered() < len(c.length) {
			return nil, nil
		}
		size, err := c.readLength()
		if err != nil {
			return nil, err
		}
		c.pendingSize = size
	}
	if c.wireBuffered() < c.pendingSize+shadowaead.Overhead {
		return nil, nil
	}
	return c.ReadChunk()
}

func (c *stream2022) nextLength() (int, error) {
	if c.pendingSize > 0 {
		size := c.pendingSize
		c.pendingSize = 0
		return size, nil
	}
	return c.readLength()
}

func (c *stream2022) readLength() (int, error) {
	header := c.length[:]
	if err := c.readWireFull(header); err != nil {
		return 0, err
	}
	data, err := c.reader.DecryptInPlace(header)
	if err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(data))
	if n == 0 {
		return 0, ss2022.ErrZeroLengthChunk
	}
	return n, nil
}

func (c *stream2022) YieldAfterChunk(active bool) bool {
	return c.YieldAfterFrame(active, len(c.length))
}

func (c *stream2022) HasInitialPayload() bool { return c.pending != nil }

func (c *frameReader) InitialPayload() []byte {
	if c.pending == nil {
		return nil
	}
	return c.pending.Bytes()
}

func (c *frameReader) DiscardInitialPayload(n int) {
	c.pending.pos += n
	if c.pending.pos == len(c.pending.data) {
		c.releasePending()
	}
}

func (c *stream2022) overhead() int {
	if c.writer != nil {
		return frameOverhead
	}
	return responseOverhead - 2*(32-len(c.key))
}

func (c *stream2022) WriteBuffer(size int) adapter.Buffer {
	return takeFrame(min(size, ss.MaxPacketSize) + responseOverhead)
}

func (c *stream2022) PrepareWrite(buf []byte) ([]byte, func([]byte) (int, error)) {
	if len(buf) <= responseOverhead {
		return buf, c.Write
	}
	start := responseOverhead - shadowaead.Overhead
	return buf[start : len(buf)-shadowaead.Overhead], func(p []byte) (int, error) {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		return c.writeFrame(buf[responseOverhead-c.overhead():], p)
	}
}

func (c *stream2022) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	b := takeFrame(min(len(p), ss.MaxPacketSize) + c.overhead())
	defer b.Release()
	sent := 0
	for len(p) > 0 {
		n := min(len(p), ss.MaxPacketSize)
		if _, err := c.writeFrame(b.data, p[:n]); err != nil {
			return sent, err
		}
		sent += n
		p = p[n:]
	}
	return sent, nil
}

func (c *stream2022) writeFrame(buf, p []byte) (int, error) {
	n := len(p)
	out := buf[:0]
	if c.writer == nil {
		salt := buf[:len(c.key)]
		rand.Read(salt)
		writer, err := streamCipher(c.key, salt)
		if err != nil {
			return 0, err
		}
		c.writer = writer
		header := ss2022.AppendTCPResponseHeader(salt, time.Now(), c.salt[:len(salt)], n)
		out = writer.EncryptAppend(salt, header[len(salt):])
	} else {
		header := binary.BigEndian.AppendUint16(out, uint16(n))
		out = c.writer.EncryptInPlace(header)
	}
	out = c.writer.EncryptAppend(out, p)
	written, err := c.bulk.Write(out)
	if err != nil {
		return 0, err
	}
	if written != len(out) {
		return 0, io.ErrShortWrite
	}
	return n, nil
}
