package testclient

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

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
