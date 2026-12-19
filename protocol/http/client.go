package http

import (
	"bufio"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"

	"mio/config"
	"mio/protocol"
)

type tunnel struct {
	net.Conn
	reader *bufio.Reader
}

func (c *tunnel) Read(b []byte) (int, error) { return c.reader.Read(b) }

func (Adapter) Client(p config.Proxy) (*protocol.Client, error) {
	return &protocol.Client{TCP: func(c net.Conn, dst netip.AddrPort) (net.Conn, error) {
		req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: dst.String()}, Host: dst.String(), Header: make(http.Header)}
		if p.Username != "" {
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(p.Username+":"+p.Password)))
		}
		if err := req.Write(c); err != nil {
			return nil, err
		}
		header := &io.LimitedReader{R: c, N: 32 << 10}
		reader := bufio.NewReader(header)
		resp, err := http.ReadResponse(reader, req)
		if err != nil || resp.StatusCode != http.StatusOK {
			return nil, errors.New("HTTP CONNECT rejected")
		}
		if reader.Buffered() == 0 {
			return c, nil
		}
		header.N = 1<<63 - 1
		return &tunnel{c, reader}, nil
	}}, nil
}
