package server

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	logging "mio/log"
	"mio/service/panel"
	"mio/transport/http2"
	"mio/transport/websocket"
)

type session struct {
	logID      logging.ID
	accepted   time.Time
	claimed    atomic.Bool
	server     *Server
	addr       string
	raw        net.Conn
	cancel     context.CancelFunc
	owner      *user
	devices    *panel.DeviceSet
	source     netip.Addr
	sourcePort uint16
	revoked    bool
	singleTCP  bool
	deadline   sync.Mutex
	open       int
	id         int64
	jobs       sync.WaitGroup
}

type sessionKey struct{}

func (a *session) singleStream(network string) bool {
	return a != nil && a.singleTCP && network == "tcp"
}

func (a *session) process(ctx context.Context, n *node) {
	s := a.server
	a.singleTCP = n.protocol == "shadowsocks" && !n.multiplex && (n.transport == "" || n.transport == "tcp")
	a.inbound(a.logID, n)
	var ws net.Conn
	defer func() {
		a.cancel()
		a.raw.Close()
		if ws != nil {
			ws.Close()
		}
		s.mu.Lock()
		delete(s.active, a)
		if a.owner == nil {
			s.handshakes--
		} else {
			a.releaseUser()
		}
		s.mu.Unlock()
		a.jobs.Wait()
	}()
	if err := a.raw.SetDeadline(time.Now().Add(s.cfg.Timeouts.Handshake)); err != nil {
		return
	}
	c := a.raw
	if n.transportLayer != nil && !n.transportLayer.Listener() {
		handshake, stop := context.WithTimeout(ctx, s.cfg.Timeouts.Handshake)
		var err error
		c, err = n.transportLayer.Handshake(handshake, c)
		stop()
		if err != nil {
			a.handshakeFailed("transport", err)
			return
		}
	}
	if n.tls != nil && n.transport != "xhttp" {
		server := tls.Server(c, n.tls)
		if err := server.HandshakeContext(ctx); err != nil {
			a.handshakeFailed("tls", err)
			return
		}
		c = server
	}
	if n.transport == "h2" || n.transport == "grpc" {
		opt := http2.Options{Path: n.path, Hosts: n.hosts, Service: n.service, Handshake: s.cfg.Timeouts.Handshake, Idle: s.cfg.Timeouts.Idle}
		opt.Serve(ctx, c, n.serve.TCP)
		return
	}
	framed := n.transport == "ws"
	if framed || n.transport == "httpupgrade" {
		opt := websocket.Options{Path: n.path, Host: n.host, Framed: framed, RespondNotFound: framed && n.panel != nil}
		var err error
		c, err = opt.Upgrade(ctx, c)
		if err != nil {
			a.handshakeFailed("upgrade", err)
			return
		}
		if framed {
			ws = c
		}
	}
	if err := n.serve.TCP(ctx, c); err != nil {
		a.handshakeFailed("protocol", err)
	}
}
