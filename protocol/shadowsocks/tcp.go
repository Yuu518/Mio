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
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/crypto/chacha20poly1305"

	"mio/protocol"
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
		input := streamInput(c)
		defer releaseInput(input)
		var header [32 + 2 + shadowaead.Overhead]byte
		head := header[:m.size+2+shadowaead.Overhead]
		if _, err := io.ReadFull(input, head); err != nil {
			return err
		}
		frame := takeFrame(shadowaead.MaxPacketSize + shadowaead.Overhead)
		defer frame.Release()
		source := &aeadInput{BufferedConn: input}
		var nonce [chacha20poly1305.NonceSizeX]byte
		for i, key := range keys {
			aead, err := m.session(key, head[:m.size])
			if err != nil {
				return err
			}
			reader := shadowaead.NewRawReader(source, aead, frame.data, nonce[:aead.NonceSize()])
			if err = reader.ReadWithLengthChunk(head[m.size:]); err != nil {
				if nonce[0] != 0 {
					return err
				}
				continue
			}
			dst, err := M.SocksaddrSerializer.ReadAddrPort(reader)
			if err != nil {
				return err
			}
			stream := &aeadStream{aeadInput: source, method: m, key: key, reader: reader}
			return h.NewConnection(auth.ContextWithUser(ctx, ids[i]), stream, M.Metadata{Source: M.SocksaddrFromNet(c.RemoteAddr()), Destination: dst})
		}
		return protocol.ErrAuthentication
	}
}

type aeadInput struct {
	*singbridge.BufferedConn
	bulk bool
}

func (r *aeadInput) Read(p []byte) (int, error) {
	if r.bulk && r.Reader.Buffered() == 0 {
		return r.Conn.Read(p)
	}
	return r.Reader.Read(p)
}

type aeadStream struct {
	*aeadInput
	method  aeadMethod
	key     []byte
	reader  *shadowaead.Reader
	writer  *shadowaead.Writer
	writeMu sync.Mutex
}

func (c *aeadStream) HasInitialPayload() bool { return c.reader.Cached() > 0 }
func (c *aeadStream) InitialPayload() []byte  { return c.reader.CachedSlice() }
func (c *aeadStream) Read(b []byte) (int, error) {
	n, err := c.reader.Read(b)
	c.bulk = n > smallFrameSize
	return n, err
}

func (c *aeadStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	prefix := 0
	if c.writer == nil {
		prefix = c.method.size
	}
	frame := takeFrame(prefix + frameOverhead + min(len(p), shadowaead.MaxPacketSize))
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
		n := min(len(p), shadowaead.MaxPacketSize)
		out := buf.With(frame.data)
		out.Extend(prefix)
		header := binary.BigEndian.AppendUint16(frame.data[:prefix], uint16(n))
		c.writer.WriteChunk(out, header[prefix:])
		c.writer.WriteChunk(out, p[:n])
		written, err := c.Conn.Write(out.Bytes())
		if err != nil {
			return sent, err
		}
		if written != out.Len() {
			return sent, io.ErrShortWrite
		}
		prefix = 0
		sent += n
		p = p[n:]
	}
	return sent, nil
}
