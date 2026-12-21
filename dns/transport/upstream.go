package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type Upstream struct {
	scheme, addr, serverName, uri string
	web                           *http.Client
	close                         func()
}

func Parse(s string) (Upstream, error) {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return Upstream{}, errors.New("invalid DNS server")
	}
	port, ok := map[string]string{"udp": "53", "tcp": "53", "tls": "853", "https": "443", "h3": "443", "quic": "853"}[u.Scheme]
	if !ok {
		return Upstream{}, fmt.Errorf("unsupported DNS scheme %q", u.Scheme)
	}
	if u.Port() != "" {
		n, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || n == 0 {
			return Upstream{}, errors.New("invalid DNS port")
		}
		port = u.Port()
	}
	a := Upstream{scheme: u.Scheme, addr: net.JoinHostPort(u.Hostname(), port), serverName: u.Hostname(), close: func() {}}
	if u.Scheme == "https" || u.Scheme == "h3" {
		a.web = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if u.Scheme == "h3" {
			h := &http3.Transport{}
			a.web.Transport = h
			a.close = func() { h.Close() }
		} else {
			t := &http.Transport{ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 8, IdleConnTimeout: time.Minute}
			a.web.Transport = t
			a.close = t.CloseIdleConnections
		}
		u.Scheme = "https"
		if u.Path == "" {
			u.Path = "/dns-query"
		}
		a.uri = u.String()
	} else if u.Path != "" || u.RawQuery != "" {
		return Upstream{}, errors.New("unexpected DNS server path")
	}
	return a, nil
}

func (a Upstream) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if a.web != nil {
		data, err := q.Pack()
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.uri, bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := a.web.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if resp.StatusCode != 200 || media != "application/dns-message" {
			return nil, errors.New("invalid DNS HTTP response")
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		if err != nil || len(raw) > 65535 {
			return nil, errors.New("invalid DNS body")
		}
		msg := new(dns.Msg)
		return msg, msg.Unpack(raw)
	}
	if a.scheme == "quic" {
		return a.doq(ctx, q)
	}
	c := &dns.Client{Net: a.scheme, UDPSize: 4096}
	if deadline, ok := ctx.Deadline(); ok {
		c.Timeout = time.Until(deadline)
	}
	if a.scheme == "tls" {
		c.Net = "tcp-tls"
		c.TLSConfig = &tls.Config{ServerName: a.serverName, MinVersion: tls.VersionTLS12}
	}
	send := func() (*dns.Msg, error) {
		conn, err := c.DialContext(ctx, a.addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		reply, _, err := c.ExchangeWithConnContext(ctx, q, conn)
		return reply, err
	}
	reply, err := send()
	if err == nil && reply.Truncated && a.scheme == "udp" {
		c.Net = "tcp"
		reply, err = send()
	}
	return reply, err
}

func (a Upstream) doq(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	conn, err := quic.DialAddr(ctx, a.addr, &tls.Config{NextProtos: []string{"doq"}, ServerName: a.serverName}, nil)
	if err != nil {
		return nil, err
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if end, ok := ctx.Deadline(); ok {
		stream.SetDeadline(end)
	}
	stop := context.AfterFunc(ctx, func() { stream.CancelRead(0); stream.CancelWrite(0) })
	defer stop()
	msg := q.Copy()
	msg.Id = 0
	raw, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	if _, err = stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)); err != nil {
		return nil, err
	}
	if err = stream.Close(); err != nil {
		return nil, err
	}
	var size uint16
	if err = binary.Read(stream, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	raw = make([]byte, size)
	if _, err = io.ReadFull(stream, raw); err != nil {
		return nil, err
	}
	if err = msg.Unpack(raw); err != nil {
		return nil, err
	}
	if msg.Id != 0 {
		return nil, errors.New("invalid DoQ ID")
	}
	msg.Id = q.Id
	return msg, nil
}

func (a Upstream) Transport() string { return a.scheme }

func (a Upstream) Close() { a.close() }
