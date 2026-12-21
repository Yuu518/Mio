package testclient

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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
