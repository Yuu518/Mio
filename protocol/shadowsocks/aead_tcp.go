package shadowsocks

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sync"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/crypto/chacha20poly1305"

	"mio/adapter"
	"mio/common/tcpio"
	"mio/protocol/singbridge"
)

type aeadMethod struct {
	size      int
	newCipher func([]byte) (cipher.AEAD, error)
}

func aesGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func classicMethod(name string) (aeadMethod, error) {
	switch name {
	case "aes-128-gcm":
		return aeadMethod{16, aesGCM}, nil
	case "aes-192-gcm":
		return aeadMethod{24, aesGCM}, nil
	case "aes-256-gcm":
		return aeadMethod{32, aesGCM}, nil
	case "chacha20-ietf-poly1305":
		return aeadMethod{32, chacha20poly1305.New}, nil
	case "xchacha20-ietf-poly1305":
		return aeadMethod{32, chacha20poly1305.NewX}, nil
	default:
		return aeadMethod{}, shadowsocks.ErrBadKey
	}
}

func (m aeadMethod) session(key, salt []byte) (cipher.AEAD, error) {
	var material [32]byte
	shadowaead.Kdf(key, salt, buf.With(material[:m.size]))
	aead, err := m.newCipher(material[:m.size])
	clear(material[:])
	return aead, err
}

func (m aeadMethod) server(ids []int64, keys [][]byte, h singbridge.Handler) func(context.Context, net.Conn) error {
	return func(ctx context.Context, c net.Conn) error {
		raw := tcpio.New(c)
		input := streamInput(c, raw)
		defer releaseInput(input)
		var header [32 + 2 + shadowaead.Overhead]byte
		head := header[:m.size+2+shadowaead.Overhead]
		if _, err := io.ReadFull(input, head); err != nil {
			return err
		}
		stream := &aeadStream{aeadInput: aeadInput{BufferedConn: input}, method: m, output: raw}
		defer stream.releasePending()
		defer stream.releaseAhead()
		for i, key := range keys {
			aead, err := m.session(key, head[:m.size])
			if err != nil {
				return err
			}
			stream.reader = aead
			length, err := stream.decodeLength(head[m.size:])
			if err != nil {
				continue
			}
			stream.key = key
			stream.pending, err = stream.readFrame(length)
			if err != nil {
				return err
			}
			dst, err := M.SocksaddrSerializer.ReadAddrPort(stream)
			if err != nil {
				return err
			}
			return h.AuthenticatedStream(ctx, ids[i], stream, dst)
		}
		return adapter.ErrAuthentication
	}
}

type aeadInput struct {
	*singbridge.BufferedConn
	readAhead bool
	ahead     *frame2022
	err       error
}

func (r *aeadInput) releaseAhead() {
	if r.ahead != nil {
		r.ahead.Release()
		r.ahead = nil
	}
}

func (r *aeadInput) consume(n int) {
	r.ahead.pos += n
	if r.ahead.pos == len(r.ahead.data) {
		r.releaseAhead()
	}
}

func (r *aeadInput) fill() error {
	r.ahead = takeFrame(64 << 10)
	n, err := r.Reader.Read(r.ahead.data)
	if n == 0 {
		r.releaseAhead()
		return err
	}
	r.ahead.data = r.ahead.data[:n]
	r.err = err
	return nil
}

func (r *aeadInput) Read(p []byte) (int, error) {
	if r.ahead == nil {
		if r.err != nil {
			err := r.err
			r.err = nil
			return 0, err
		}
		if !r.readAhead || len(p) <= smallFrameSize || r.Reader.Buffered() != 0 {
			return r.Reader.Read(p)
		}
		if err := r.fill(); err != nil || r.ahead == nil {
			return 0, err
		}
	}
	n := copy(p, r.ahead.Bytes())
	r.consume(n)
	return n, nil
}

type aeadStream struct {
	aeadInput
	frameReader
	method  aeadMethod
	key     []byte
	reader  cipher.AEAD
	nonce   [chacha20poly1305.NonceSizeX]byte
	length  [2 + shadowaead.Overhead]byte
	writer  *shadowaead.Writer
	output  io.Writer
	writeMu sync.Mutex
}

func (c *aeadStream) HasInitialPayload() bool { return c.pending != nil }

func (c *aeadStream) decodeLength(header []byte) (uint16, error) {
	reader := shadowaead.NewRawReader(&c.aeadInput, c.reader, c.length[:], c.nonce[:c.reader.NonceSize()])
	if err := reader.ReadExternalChunk(header); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(reader.CachedSlice()), nil
}

func (c *aeadStream) readFrame(length uint16) (*frame2022, error) {
	if length > shadowaead.MaxPacketSize {
		return nil, shadowaead.ErrPacketTooLarge
	}
	if c.readAhead && length > smallFrameSize && c.ahead == nil && c.Reader.Buffered() == 0 && c.err == nil {
		if err := c.fill(); err != nil {
			return nil, err
		}
	}
	frame := takeFrame(int(length) + shadowaead.Overhead)
	reader := shadowaead.NewRawReader(&c.aeadInput, c.reader, frame.data, c.nonce[:c.reader.NonceSize()])
	var err error
	if c.ahead != nil && len(c.ahead.Bytes()) >= len(frame.data) {
		err = reader.ReadExternalChunk(c.ahead.Bytes()[:len(frame.data)])
		c.consume(len(frame.data))
	} else {
		err = reader.ReadWithLength(length)
	}
	if err != nil {
		frame.Release()
		return nil, err
	}
	frame.data = frame.data[:length]
	c.readAhead = length > smallFrameSize || c.readAhead && length < frameOverhead
	return frame, nil
}

func (c *aeadStream) nextFrame() (*frame2022, error) {
	if _, err := io.ReadFull(&c.aeadInput, c.length[:]); err != nil {
		return nil, err
	}
	length, err := c.decodeLength(c.length[:])
	if err != nil {
		return nil, err
	}
	return c.readFrame(length)
}

func (c *aeadStream) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if c.pending == nil {
		frame, err := c.nextFrame()
		if err != nil {
			return 0, err
		}
		c.pending = frame
	}
	n := copy(b, c.pending.Bytes())
	c.DiscardInitialPayload(n)
	return n, nil
}

func (c *aeadStream) ReadChunk() (adapter.Buffer, error) {
	if c.pending != nil {
		frame := c.pending
		c.pending = nil
		return frame, nil
	}
	frame, err := c.nextFrame()
	if err != nil {
		return nil, err
	}
	return frame, nil
}

func (c *aeadStream) TryReadChunk() (adapter.Buffer, error) {
	if c.pending == nil && (c.ahead == nil || len(c.ahead.Bytes()) < shadowaead.MaxPacketSize+frameOverhead) {
		return nil, nil
	}
	return c.ReadChunk()
}

func (c *aeadStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	prefix, frames := 0, 1
	if c.writer == nil {
		prefix = c.method.size
	} else if len(p) > shadowaead.MaxPacketSize {
		frames = 2
	}
	limit := frames * shadowaead.MaxPacketSize
	frame := takeFrame(prefix + frames*frameOverhead + min(len(p), limit))
	defer frame.Release()
	if c.writer == nil {
		salt := frame.data[:prefix]
		rand.Read(salt)
		aead, err := c.method.session(c.key, salt)
		if err != nil {
			return 0, err
		}
		c.writer = shadowaead.NewRawWriter(c.Conn, aead, shadowaead.MaxPacketSize, nil, make([]byte, aead.NonceSize()))
	}
	sent := 0
	for len(p) > 0 {
		out := buf.With(frame.data)
		out.Extend(prefix)
		batch := min(len(p), limit)
		for offset := 0; offset < batch; {
			n := min(batch-offset, shadowaead.MaxPacketSize)
			header := binary.BigEndian.AppendUint16(out.FreeBytes()[:0], uint16(n))
			c.writer.WriteChunk(out, header)
			c.writer.WriteChunk(out, p[offset:offset+n])
			offset += n
		}
		output := io.Writer(c.Conn)
		if c.output != nil && out.Len() > smallFrameSize {
			output = c.output
		}
		written, err := output.Write(out.Bytes())
		if written != out.Len() {
			if batch > shadowaead.MaxPacketSize && written >= shadowaead.MaxPacketSize+frameOverhead {
				sent += shadowaead.MaxPacketSize
			}
			if err == nil {
				err = io.ErrShortWrite
			}
			return sent, err
		}
		prefix = 0
		sent += batch
		if err != nil {
			return sent, err
		}
		p = p[batch:]
	}
	return sent, nil
}
