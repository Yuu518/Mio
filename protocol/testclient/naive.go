package testclient

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
)

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func wrapBuffered(raw net.Conn, limit *io.LimitedReader, reader *bufio.Reader) net.Conn {
	if reader.Buffered() == 0 {
		return raw
	}
	if limit != nil {
		limit.N = 1<<63 - 1
	}
	return &bufferedConn{Conn: raw, reader: reader}
}

func HTTPConnect(raw net.Conn, dst netip.AddrPort, username, password string) (net.Conn, error) {
	target := dst.String()
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: target},
		Host:   target,
		Header: make(http.Header),
	}
	if username != "" || password != "" {
		token := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		req.Header.Set("Proxy-Authorization", "Basic "+token)
	}
	if err := req.Write(raw); err != nil {
		return nil, err
	}
	limit := &io.LimitedReader{R: raw, N: 32 << 10}
	reader := bufio.NewReader(limit)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP CONNECT rejected with status %d", resp.StatusCode)
	}
	return wrapBuffered(raw, limit, reader), nil
}

func HTTPUpgrade(raw net.Conn, host, path string) (net.Conn, error) {
	if path == "" {
		path = "/"
	}
	if host == "" {
		host = "localhost"
	}
	if _, err := fmt.Fprintf(raw, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", path, host); err != nil {
		return nil, err
	}
	limit := &io.LimitedReader{R: raw, N: 32 << 10}
	reader := bufio.NewReader(limit)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body.Close()
		return nil, fmt.Errorf("HTTPUpgrade rejected with status %d", resp.StatusCode)
	}
	return wrapBuffered(raw, limit, reader), nil
}

func NaiveH1(raw net.Conn, dst netip.AddrPort, username, password string) (net.Conn, error) {
	if username == "" || password == "" {
		return nil, errors.New("Naive requires username and password")
	}
	target := dst.String()
	auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	pad := rand.Text() + rand.Text()
	if _, err := fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nPadding: %s\r\n\r\n", target, target, auth, pad); err != nil {
		return nil, err
	}
	limit := &io.LimitedReader{R: raw, N: 32 << 10}
	reader := bufio.NewReader(limit)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Naive HTTP/1.1 CONNECT rejected with status %d", resp.StatusCode)
	}
	if resp.Header.Get("Padding") == "" {
		return nil, errors.New("missing Naive Padding response header")
	}
	limit.N = 1<<63 - 1
	return &naivePaddedConn{Conn: raw, input: reader}, nil
}

func NaiveH2(ctx context.Context, dialTLS func(context.Context) (*tls.Conn, error), dst netip.AddrPort, username, password string) (net.Conn, func(), error) {
	if username == "" || password == "" {
		return nil, nil, errors.New("Naive requires username and password")
	}
	var rawConn atomic.Pointer[tls.Conn]
	reqCtx, cancel := context.WithCancel(ctx)
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		Protocols:         protocols,
		DialTLSContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			c, err := dialTLS(dctx)
			if err != nil {
				return nil, err
			}
			if c.ConnectionState().NegotiatedProtocol != "h2" {
				c.Close()
				return nil, fmt.Errorf("Naive HTTP/2 requires ALPN h2, negotiated %q", c.ConnectionState().NegotiatedProtocol)
			}
			rawConn.Store(c)
			if reqCtx.Err() != nil {
				c.Close()
				return nil, reqCtx.Err()
			}
			return c, nil
		},
	}
	closeRaw := func() {
		if c := rawConn.Load(); c != nil {
			_ = c.Close()
		}
	}
	pr, pw := io.Pipe()
	target := dst.String()
	auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	req := &http.Request{
		Method:        http.MethodConnect,
		URL:           &url.URL{Scheme: "https", Host: target},
		Host:          target,
		Header:        make(http.Header),
		Body:          pr,
		ContentLength: -1,
	}
	req.Header.Set("Proxy-Authorization", "Basic "+auth)
	req.Header.Set("Padding", rand.Text()+rand.Text())
	resp, err := tr.RoundTrip(req.WithContext(reqCtx))
	if err != nil {
		pw.Close()
		pr.Close()
		cancel()
		tr.CloseIdleConnections()
		closeRaw()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Padding") == "" {
		resp.Body.Close()
		pw.Close()
		cancel()
		tr.CloseIdleConnections()
		closeRaw()
		if resp.StatusCode != http.StatusOK {
			return nil, nil, fmt.Errorf("Naive HTTP/2 CONNECT rejected with status %d", resp.StatusCode)
		}
		return nil, nil, errors.New("missing Naive Padding response header")
	}
	stream := newH2StreamConn(rawConn.Load(), resp.Body, pw, cancel, tr.CloseIdleConnections)
	padded := &naivePaddedConn{Conn: stream, input: stream}
	return padded, func() { padded.Close() }, nil
}

func H2Transport(ctx context.Context, dial func(context.Context) (net.Conn, error), useTLS bool, host, path, service string) (net.Conn, func(), error) {
	grpcMode := service != ""
	if grpcMode {
		path = "/" + strings.TrimPrefix(service, "/") + "/Tun"
	} else if path == "" {
		path = "/"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if host == "" {
		host = "localhost"
	}
	var rawConn atomic.Pointer[net.Conn]
	reqCtx, cancel := context.WithCancel(ctx)
	protocols := new(http.Protocols)
	scheme := "https"
	tr := &http.Transport{
		Protocols: protocols,
	}
	storeRaw := func(c net.Conn) error {
		cp := c
		rawConn.Store(&cp)
		if reqCtx.Err() != nil {
			c.Close()
			return reqCtx.Err()
		}
		return nil
	}
	closeRaw := func() {
		if p := rawConn.Load(); p != nil && *p != nil {
			_ = (*p).Close()
		}
	}
	if useTLS {
		protocols.SetHTTP2(true)
		tr.ForceAttemptHTTP2 = true
		tr.DialTLSContext = func(dctx context.Context, _, _ string) (net.Conn, error) {
			c, err := dial(dctx)
			if err != nil {
				return nil, err
			}
			if tc, ok := c.(*tls.Conn); ok && tc.ConnectionState().NegotiatedProtocol != "h2" {
				c.Close()
				return nil, fmt.Errorf("HTTP/2 transport requires ALPN h2, negotiated %q", tc.ConnectionState().NegotiatedProtocol)
			}
			if err := storeRaw(c); err != nil {
				return nil, err
			}
			return c, nil
		}
	} else {
		scheme = "http"
		protocols.SetUnencryptedHTTP2(true)
		tr.DialContext = func(dctx context.Context, _, _ string) (net.Conn, error) {
			c, err := dial(dctx)
			if err != nil {
				return nil, err
			}
			if err := storeRaw(c); err != nil {
				return nil, err
			}
			return c, nil
		}
	}
	pr, pw := io.Pipe()
	req := &http.Request{
		Method:        http.MethodPost,
		URL:           &url.URL{Scheme: scheme, Host: host, Path: path},
		Host:          host,
		Header:        make(http.Header),
		Body:          pr,
		ContentLength: -1,
	}
	if grpcMode {
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Te", "trailers")
	}
	resp, err := tr.RoundTrip(req.WithContext(reqCtx))
	if err != nil {
		pw.Close()
		pr.Close()
		cancel()
		tr.CloseIdleConnections()
		closeRaw()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		pw.Close()
		cancel()
		tr.CloseIdleConnections()
		closeRaw()
		return nil, nil, fmt.Errorf("HTTP/2 transport rejected with status %d", resp.StatusCode)
	}
	var underlying net.Conn
	if p := rawConn.Load(); p != nil {
		underlying = *p
	}
	stream := newH2StreamConn(underlying, resp.Body, pw, cancel, tr.CloseIdleConnections)
	var out net.Conn = stream
	if grpcMode {
		out = &gunConn{Conn: stream, input: bufio.NewReaderSize(stream, 64<<10)}
	}
	return out, func() { out.Close() }, nil
}

type h2StreamConn struct {
	raw        net.Conn
	body       io.ReadCloser
	writer     *io.PipeWriter
	cancel     context.CancelFunc
	closePool  func()
	mu         sync.Mutex
	readTimer  *time.Timer
	writeTimer *time.Timer
	readGen    uint64
	writeGen   uint64
	closed     bool
}

func newH2StreamConn(raw net.Conn, body io.ReadCloser, writer *io.PipeWriter, cancel context.CancelFunc, closePool func()) *h2StreamConn {
	return &h2StreamConn{raw: raw, body: body, writer: writer, cancel: cancel, closePool: closePool}
}

func (c *h2StreamConn) Read(b []byte) (int, error)  { return c.body.Read(b) }
func (c *h2StreamConn) Write(b []byte) (int, error) { return c.writer.Write(b) }

func (c *h2StreamConn) LocalAddr() net.Addr {
	if c.raw != nil {
		return c.raw.LocalAddr()
	}
	return &net.TCPAddr{}
}

func (c *h2StreamConn) RemoteAddr() net.Addr {
	if c.raw != nil {
		return c.raw.RemoteAddr()
	}
	return &net.TCPAddr{}
}

func (c *h2StreamConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	if c.readTimer != nil {
		c.readTimer.Stop()
	}
	if c.writeTimer != nil {
		c.writeTimer.Stop()
	}
	c.mu.Unlock()
	err := errors.Join(c.writer.Close(), c.body.Close())
	c.cancel()
	if c.closePool != nil {
		c.closePool()
	}
	if c.raw != nil {
		_ = c.raw.Close()
	}
	return err
}

func (c *h2StreamConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *h2StreamConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if c.readTimer != nil {
		c.readTimer.Stop()
	}
	c.readGen++
	if !t.IsZero() {
		gen := c.readGen
		c.readTimer = time.AfterFunc(time.Until(t), func() { c.expire(true, gen) })
	}
	return nil
}

func (c *h2StreamConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if c.writeTimer != nil {
		c.writeTimer.Stop()
	}
	c.writeGen++
	if !t.IsZero() {
		gen := c.writeGen
		c.writeTimer = time.AfterFunc(time.Until(t), func() { c.expire(false, gen) })
	}
	return nil
}

func (c *h2StreamConn) expire(read bool, gen uint64) {
	c.mu.Lock()
	if c.closed || (read && gen != c.readGen) || (!read && gen != c.writeGen) {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	_ = c.writer.CloseWithError(os.ErrDeadlineExceeded)
	_ = c.body.Close()
	c.cancel()
}

type naivePaddedConn struct {
	net.Conn
	input                      io.Reader
	received, sent, left, skip int
	writeMu                    sync.Mutex
}

func (c *naivePaddedConn) Read(b []byte) (int, error) {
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
		c.left = int(binary.BigEndian.Uint16(hdr[:2]))
		c.skip = int(hdr[2])
	}
	n, err := c.input.Read(b[:min(c.left, len(b))])
	c.left -= n
	return n, err
}

func (c *naivePaddedConn) Write(data []byte) (int, error) {
	c.writeMu.Lock()
	if c.sent >= 8 {
		c.writeMu.Unlock()
		return c.Conn.Write(data)
	}
	defer c.writeMu.Unlock()
	total := 0
	for len(data) > 0 {
		if c.sent >= 8 {
			n, err := c.Conn.Write(data)
			return total + n, err
		}
		count := min(65535, len(data))
		var pad [1]byte
		_, _ = rand.Read(pad[:])
		padLen := int(pad[0] & 31)
		frame := buf.Get(3 + count + padLen)
		binary.BigEndian.PutUint16(frame[:2], uint16(count))
		frame[2] = byte(padLen)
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

type gunConn struct {
	net.Conn
	input   *bufio.Reader
	left    int
	writeMu sync.Mutex
	scratch []byte
}

func (g *gunConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for g.left == 0 {
		var head [5]byte
		if _, err := io.ReadFull(g.input, head[:]); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(head[1:])
		if head[0] != 0 || size > 4<<20 {
			return 0, errors.New("invalid gRPC message")
		}
		if size == 0 {
			continue
		}
		field, err := g.input.ReadByte()
		if err != nil || field != 10 {
			return 0, errors.New("invalid gRPC field")
		}
		n, err := binary.ReadUvarint(g.input)
		if err != nil || n > uint64(size) || n+1+uint64(len(binary.AppendUvarint(nil, n))) != uint64(size) {
			return 0, errors.New("invalid gRPC payload size")
		}
		g.left = int(n)
	}
	n, err := g.input.Read(p[:min(g.left, len(p))])
	g.left -= n
	return n, err
}

func (g *gunConn) Write(p []byte) (int, error) {
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := min(len(p), 32<<10)
		var hdr [16]byte
		hdr[5] = 10
		head := binary.AppendUvarint(hdr[:6], uint64(chunk))
		binary.BigEndian.PutUint32(head[1:5], uint32(len(head)-5+chunk))
		need := len(head) + chunk
		if cap(g.scratch) < need {
			g.scratch = make([]byte, need)
		}
		frame := g.scratch[:need]
		copy(frame, head)
		copy(frame[len(head):], p[:chunk])
		n, err := g.Conn.Write(frame)
		if err != nil {
			if n > len(head) {
				total += n - len(head)
			}
			return total, err
		}
		if n != len(frame) {
			return total, io.ErrShortWrite
		}
		total += chunk
		p = p[chunk:]
	}
	return total, nil
}
