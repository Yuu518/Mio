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
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
)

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
