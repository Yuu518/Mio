package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"mio/protocol/testclient"
)

func listen(ctx context.Context, addr netip.AddrPort, peer netip.Addr, handle func(context.Context, net.Conn)) (func(), error) {
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.AcceptTCP()
			if err != nil {
				return
			}
			if c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr() != peer {
				c.Close()
				continue
			}
			wg.Go(func() {
				defer c.Close()
				stop := context.AfterFunc(ctx, func() { c.Close() })
				defer stop()
				handle(ctx, c)
			})
		}
	})
	return func() { cancel(); ln.Close(); wg.Wait() }, nil
}

func transfer(c net.Conn, data []byte, send bool) error {
	for range block / len(data) {
		if send {
			n, err := c.Write(data)
			if err != nil {
				return err
			}
			if n != len(data) {
				return io.ErrShortWrite
			}
		} else if _, err := io.ReadFull(c, data); err != nil {
			return err
		}
	}
	return nil
}

func (s settings) respond(c net.Conn) {
	c.SetDeadline(time.Now().Add(8 * time.Second))
	hello := make([]byte, 17)
	if _, err := io.ReadFull(c, hello); err != nil || !bytes.Equal(hello, s.hello(hello[16])) {
		return
	}
	ack := []byte{1}
	if _, err := c.Write(ack); err != nil {
		return
	}
	c.SetDeadline(time.Now().Add(150 * time.Second))
	if hello[16] == 'h' {
		if _, err := io.ReadFull(c, ack); err == nil {
			c.Write(ack)
		}
		return
	}
	buf := make([]byte, 64<<10)
	for {
		switch hello[16] {
		case 'u':
			if transfer(c, buf, false) != nil {
				return
			}
			if _, err := c.Write(ack); err != nil {
				return
			}
		case 'd':
			if _, err := io.ReadFull(c, ack); err != nil {
				return
			}
			if transfer(c, buf, true) != nil {
				return
			}
		default:
			return
		}
	}
}

type stream struct {
	conn    net.Conn
	close   func()
	traffic usage
	err     error
}

func (s settings) dial(ctx context.Context, p stage, tc *tls.Config, id int, span *setupSpan) (net.Conn, func(), error) {
	key := s.secret(p.Protocol, id)
	addr, dst := s.server(), s.target()
	if p.Protocol == "hysteria2" {
		h, err := testclient.Connect(net.UDPAddrFromAddrPort(addr), tc, key, "")
		if err != nil {
			return nil, nil, err
		}
		c, err := h.TCP(dst.String())
		if err != nil {
			h.Close()
			return nil, nil, err
		}
		return c, func() { c.Close(); h.Close() }, nil
	}
	d := net.Dialer{Timeout: 6 * time.Second, LocalAddr: &net.TCPAddr{IP: s.A.AsSlice()}}
	raw, err := d.DialContext(ctx, "tcp4", addr.String())
	if err != nil {
		return nil, nil, err
	}
	span.tcp = time.Now()
	raw.SetDeadline(span.tcp.Add(10 * time.Second))
	var c net.Conn = raw
	if tc != nil {
		c = tls.Client(raw, tc)
	}
	switch p.Protocol {
	case "snell6", "vless":
		c, err = testclient.Dial(c, dst, p.Protocol, key, "")
	case "ss128":
		c, err = testclient.Dial(c, dst, p.Protocol, s.secret("ss128", 0)+":"+key, cipherName)
	case "vmess":
		c, err = testclient.VMess(c, dst, key)
	case "trojan":
		err = testclient.Trojan(c, dst, key)
	case "direct", "relay":
	default:
		err = errors.New("unsupported protocol")
	}
	if err != nil {
		raw.Close()
		return nil, nil, err
	}
	return c, func() { c.Close(); raw.Close() }, nil
}

func (s settings) connect(ctx context.Context, p stage, tc *tls.Config, id int, span *setupSpan) stream {
	span.start = time.Now()
	c, closeConn, err := s.dial(ctx, p, tc, id, span)
	if err != nil {
		return stream{err: err}
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	hello := s.hello(p.Direction[0])
	var ack [1]byte
	if _, err = c.Write(hello); err == nil {
		span.sent = time.Now()
		_, err = io.ReadFull(c, ack[:])
	}
	if err != nil || ack[0] != 1 {
		closeConn()
		if err == nil {
			err = errors.New("missing lab response")
		}
		return stream{err: fmt.Errorf("handshake confirmation: %w", err)}
	}
	span.end = time.Now()
	c.SetDeadline(span.end.Add(140 * time.Second))
	return stream{conn: c, close: closeConn, traffic: usage{uint64(len(hello)), 1}}
}

func (c *stream) exchange(ctx context.Context, dir string, end time.Time, progress *atomic.Uint64, interval time.Duration) error {
	ack := []byte{1}
	if dir == "hold" {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(end)):
		}
		if _, err := c.conn.Write(ack); err != nil {
			return err
		}
		if _, err := io.ReadFull(c.conn, ack); err != nil {
			return err
		}
		c.traffic.Up++
		c.traffic.Down++
		return nil
	}
	buf := make([]byte, 32<<10)
	next := time.Now()
	for time.Now().Before(end) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.conn.SetDeadline(time.Now().Add(10 * time.Second))
		if dir == "up" {
			if err := transfer(c.conn, buf, true); err != nil {
				return err
			}
			if _, err := io.ReadFull(c.conn, ack); err != nil {
				return err
			}
			c.traffic.Up += block
			c.traffic.Down++
		} else {
			if _, err := c.conn.Write(ack); err != nil {
				return err
			}
			if err := transfer(c.conn, buf, false); err != nil {
				return err
			}
			c.traffic.Up++
			c.traffic.Down += block
		}
		progress.Add(block)
		if interval > 0 {
			next = next.Add(interval)
			if wait := min(time.Until(next), time.Until(end)); wait > 0 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(wait):
				}
			}
		}
	}
	return nil
}

func (s settings) load(ctx context.Context, p stage, cert []byte, progress *atomic.Uint64) (result, error) {
	if p.Direction == "udp" {
		return s.udp(ctx, p, progress)
	}
	var r result
	var tc *tls.Config
	if len(cert) > 0 {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(cert) {
			return r, errors.New("invalid lab certificate")
		}
		tc = &tls.Config{RootCAs: roots, ServerName: s.B.String()}
	}
	if p.Protocol != "direct" {
		stop, err := listen(ctx, s.target(), s.B, func(_ context.Context, c net.Conn) { s.respond(c) })
		if err != nil {
			return r, err
		}
		defer stop()
	}
	conns := make([]stream, p.Connections)
	spans := make([]setupSpan, len(conns))
	var wg sync.WaitGroup
	limit := make(chan struct{}, 24)
	setup, stopSetup := context.WithTimeout(ctx, 50*time.Second)
	defer stopSetup()
	for i := range conns {
		if p.Direction == "hold" && i > 0 && i%batchWidth == 0 {
			select {
			case <-setup.Done():
			case <-time.After(200 * time.Millisecond):
			}
		}
		limit <- struct{}{}
		if setup.Err() != nil {
			<-limit
			break
		}
		wg.Go(func() {
			defer func() { <-limit }()
			conns[i] = s.connect(setup, p, tc, i%users+1, &spans[i])
			if conns[i].err != nil {
				stopSetup()
			}
		})
	}
	wg.Wait()
	var failure error
	latencies := make([]time.Duration, 0, len(conns))
	for i := range conns {
		c := &conns[i]
		if c.conn == nil {
			if failure == nil {
				failure = c.err
			}
			continue
		}
		defer c.close()
		latencies = append(latencies, spans[i].end.Sub(spans[i].start))
	}
	r.Connected = len(latencies)
	if r.Connected != len(conns) {
		return r, errors.Join(errors.New("incomplete connection setup"), failure, setup.Err())
	}
	r.P99MS = float64(percentile99(latencies)) / 1e6
	if p.Direction == "hold" {
		r.Setup = measureSetup(spans)
	}
	start := time.Now()
	for i := range conns {
		wg.Go(func() {
			c := &conns[i]
			c.err = c.exchange(ctx, p.Direction, start.Add(p.Duration), progress, 0)
		})
	}
	wg.Wait()
	r.Seconds = time.Since(start).Seconds()
	r.Gbps = float64(progress.Load()) * 8e-9 / r.Seconds
	for i, c := range conns {
		if c.err != nil && failure == nil {
			failure = c.err
		}
		r.Traffic[i%users].Up += c.traffic.Up
		r.Traffic[i%users].Down += c.traffic.Down
	}
	return r, failure
}
