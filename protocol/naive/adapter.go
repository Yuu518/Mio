package naive

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/sagernet/sing/common/buf"

	"mio/adapter/h2"
	"mio/config"
	"mio/protocol"
)

type Adapter struct{}

func (Adapter) Read(in config.Inbound) (protocol.Credentials, error) {
	return protocol.ReadUsers(in)
}
func (Adapter) New(in config.Inbound, cred protocol.Credentials, h protocol.Handle) (*protocol.Server, error) {
	if in.TLS == nil || cred.ServerKey != "" {
		return nil, errors.New("Naive requires TLS and user passwords")
	}
	return protocol.Passwords(cred, func(key protocol.Credential) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(key.Key+":"+key.Secret))
	}, func(auth func(string) int64) *protocol.Server {
		return &protocol.Server{ALPN: []string{"h2", "http/1.1"}, TCP: func(ctx context.Context, c net.Conn) error {
			handler := func(w http.ResponseWriter, r *http.Request) {
				id, dst := authorize(auth, r)
				if id == 0 {
					w.WriteHeader(http.StatusProxyAuthRequired)
					return
				}
				w.Header().Set("Padding", rand.Text()+rand.Text())
				w.WriteHeader(http.StatusOK)
				ctl := http.NewResponseController(w)
				if ctl.Flush() != nil {
					return
				}
				stream := h2.New(c, r, w)
				defer stream.Close()
				h.Stream(r.Context(), id, &padded{Conn: stream, input: stream}, dst)
			}
			if tc, ok := c.(*tls.Conn); ok && tc.ConnectionState().NegotiatedProtocol == "h2" {
				h2.ServeConn(ctx, c, 2*time.Minute, handler)
				return nil
			}
			limit := &io.LimitedReader{R: c, N: 32768}
			reader := bufio.NewReader(limit)
			r, err := http.ReadRequest(reader)
			if err != nil {
				return err
			}
			defer r.Body.Close()
			id, dst := authorize(auth, r)
			if id == 0 {
				return errors.New("invalid Naive authentication or target")
			}
			limit.N = 1 << 62
			if _, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\nPadding: "+rand.Text()+rand.Text()+"\r\n\r\n"); err != nil {
				return err
			}
			return h.Stream(ctx, id, &padded{Conn: c, input: reader}, dst)
		}}
	})
}

func authorize(auth func(string) int64, r *http.Request) (int64, protocol.Destination) {
	var dst protocol.Destination
	id := auth(r.Header.Get("Proxy-Authorization"))
	if id == 0 || r.Method != "CONNECT" || r.Header.Get("Padding") == "" {
		return 0, dst
	}
	host, port, err := net.SplitHostPort(r.Host)
	p, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || p == 0 {
		return 0, dst
	}
	dst.Port = uint16(p)
	if ip, err := netip.ParseAddr(host); err == nil {
		dst.IP = ip.Unmap()
	} else if config.ValidDomain(host) {
		dst.Domain = host
	} else {
		return 0, dst
	}
	return id, dst
}

type padded struct {
	net.Conn
	input                      io.Reader
	received, sent, left, skip int
}

func (c *padded) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for c.left == 0 {
		if c.skip > 0 {
			if _, err := io.CopyN(io.Discard, c.input, int64(c.skip)); err != nil {
				return 0, err
			}
			c.skip = 0
		}
		if c.received >= 8 {
			return c.input.Read(b)
		}
		var hdr [3]byte
		if _, err := io.ReadFull(c.input, hdr[:]); err != nil {
			return 0, err
		}
		c.received++
		c.left = int(binary.BigEndian.Uint16(hdr[:]))
		c.skip = int(hdr[2])
	}
	n, err := c.input.Read(b[:min(c.left, len(b))])
	c.left -= n
	return n, err
}

func (c *padded) Write(data []byte) (int, error) {
	total := 0
	for len(data) > 0 {
		if c.sent >= 8 {
			n, err := c.Conn.Write(data)
			return total + n, err
		}
		count := min(65535, len(data))
		var size [1]byte
		rand.Read(size[:])
		frame := buf.Get(3 + count + int(size[0]))
		binary.BigEndian.PutUint16(frame, uint16(count))
		frame[2] = size[0]
		copy(frame[3:], data[:count])
		clear(frame[3+count:])
		n, err := c.Conn.Write(frame)
		buf.Put(frame)
		if err != nil {
			return total, err
		}
		if n != len(frame) {
			return total, io.ErrShortWrite
		}
		c.sent++
		total += count
		data = data[count:]
	}
	return total, nil
}
