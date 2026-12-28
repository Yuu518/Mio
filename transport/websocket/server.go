package websocket

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/coder/websocket"
)

type handshake struct {
	net.Conn
	reader *bufio.Reader
	header http.Header
	status int
}

func (w *handshake) Header() http.Header    { return w.header }
func (w *handshake) WriteHeader(status int) { w.status = status }
func (w *handshake) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.status != http.StatusSwitchingProtocols {
		return nil, nil, errors.New("unexpected upgrade status")
	}
	if _, err := io.WriteString(w.Conn, "HTTP/1.1 101 Switching Protocols\r\n"); err != nil {
		return nil, nil, err
	}
	if err := w.header.Write(w.Conn); err != nil {
		return nil, nil, err
	}
	if _, err := io.WriteString(w.Conn, "\r\n"); err != nil {
		return nil, nil, err
	}
	return w.Conn, bufio.NewReadWriter(w.reader, bufio.NewWriter(w.Conn)), nil
}

type stream struct {
	net.Conn
	reader *bufio.Reader
}

func (s stream) Read(p []byte) (int, error) { return s.reader.Read(p) }

type Options struct {
	Path, Host      string
	Framed          bool
	RespondNotFound bool
}

func Upgrade(ctx context.Context, conn net.Conn, path, host string, framed bool) (net.Conn, error) {
	return Options{Path: path, Host: host, Framed: framed}.Upgrade(ctx, conn)
}

func (o Options) Upgrade(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if o.Path == "" {
		o.Path = "/"
	}
	r := bufio.NewReader(io.LimitReader(conn, 16384))
	req, err := http.ReadRequest(r)
	if err != nil {
		return nil, err
	}
	if req.Method != "GET" || req.Proto != "HTTP/1.1" || req.URL.Path != o.Path || o.Host != "" && !strings.EqualFold(req.Host, o.Host) || req.ContentLength != 0 || len(req.TransferEncoding) != 0 || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		if o.RespondNotFound {
			if _, err := io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); err != nil {
				return nil, err
			}
		}
		return nil, errors.New("invalid HTTP upgrade")
	}
	w := &handshake{Conn: conn, reader: r, header: make(http.Header)}
	if o.Framed {
		ws, err := websocket.Accept(w, req, nil)
		if err != nil {
			return nil, err
		}
		return websocket.NetConn(ctx, ws, websocket.MessageBinary), nil
	}
	if !strings.EqualFold(req.Header.Get("Connection"), "upgrade") {
		return nil, errors.New("missing upgrade header")
	}
	w.header.Set("Connection", "Upgrade")
	w.header.Set("Upgrade", "websocket")
	w.WriteHeader(http.StatusSwitchingProtocols)
	if _, _, err = w.Hijack(); err != nil {
		return nil, err
	}
	return stream{conn, bufio.NewReader(io.MultiReader(io.LimitReader(r, int64(r.Buffered())), conn))}, nil
}
