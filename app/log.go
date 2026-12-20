package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"mio/config"
	"mio/dialer"
	"mio/logging"
	"mio/protocol"
	"mio/route"
)

type warningKey struct{ name, stage, reason string }
type warningLimiter struct {
	mu     sync.Mutex
	counts map[warningKey]int
}

func (l *warningLimiter) allow(key warningKey) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		l.counts = make(map[warningKey]int)
	}
	l.counts[key]++
	return l.counts[key] == 1
}

func (l *warningLimiter) flush() {
	l.mu.Lock()
	counts := l.counts
	l.counts = nil
	l.mu.Unlock()
	for key, count := range counts {
		if count > 1 {
			slog.Warn("repeated failures", "name", key.name, "stage", key.stage, "reason", key.reason, "suppressed", count-1)
		}
	}
}

func (s *Server) reportWarnings() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.warnings.flush()
		}
	}
}

type connectionLog struct {
	id, session logging.ID
	started     time.Time
	inbound     string
}

func (a *session) inbound(id logging.ID, n *node) {
	if !logging.DebugEnabled() {
		return
	}
	fields := []slog.Attr{slog.String("inbound", n.display), slog.String("protocol", n.protocol)}
	if a.raw != nil {
		addr := a.raw.RemoteAddr()
		if addr.Network() == "unix" {
			fields = append(fields, slog.String("transport", "unix"))
		} else {
			fields = append(fields, slog.String("source", addr.String()))
		}
	} else if a.source.IsValid() {
		src := a.source.String()
		if a.sourcePort > 0 {
			src = netip.AddrPortFrom(a.source, a.sourcePort).String()
		}
		fields = append(fields, slog.String("source", src))
	}
	id.Debug("inbound.accepted", fields...)
}

func (a *session) connection(n *node) connectionLog {
	log := connectionLog{id: a.logID, started: a.accepted, inbound: n.display}
	if a.logID == 0 {
		log.id, log.started = logging.NextID(), time.Now()
		a.inbound(log.id, n)
	} else if a.claimed.Swap(true) || n.multiplex {
		log.session, log.id, log.started = a.logID, logging.NextID(), time.Now()
	}
	return log
}

func (a *session) handshakeFailed(stage string, err error) {
	if logging.DebugEnabled() && !a.claimed.Load() {
		reason := logging.Reason(err)
		if errors.Is(err, protocol.ErrAuthentication) {
			reason = "invalid_credentials"
		}
		a.logID.Debug("auth.failed", slog.String("stage", stage), slog.String("reason", reason))
	}
}

func logUser(user config.UserRef) slog.Attr {
	if user.Name != "" {
		return slog.String("user", user.Name)
	}
	return slog.Int64("user", user.ID)
}

func destination(q route.Query) string {
	host := q.IP.String()
	if q.Domain != "" {
		host = logging.Domain(q.Domain)
	}
	return net.JoinHostPort(host, strconv.Itoa(int(q.Port)))
}

func (l connectionLog) result(s *Server, q route.Query, out dialer.Outcome, err error) {
	logger := slog.Default()
	level, msg := slog.LevelInfo, "connection.open"
	switch {
	case errors.Is(err, context.Canceled):
		l.id.Debug("connection.cancelled", slog.String("network", q.Network))
		return
	case errors.Is(err, dialer.ErrRejected):
		msg = "connection.rejected"
	case err != nil:
		level, msg = slog.LevelWarn, "connection.failed"
	case q.Network == "udp":
		msg = "udp.peer_open"
	}
	if !logger.Enabled(s.ctx, level) {
		return
	}
	var fields [14]slog.Attr
	attrs := fields[:0]
	if level == slog.LevelWarn {
		reason := logging.Reason(err)
		if !s.warnings.allow(warningKey{l.inbound, out.Stage, reason}) {
			return
		}
		attrs = append(attrs, slog.String("stage", out.Stage), slog.String("reason", reason), slog.Int("attempts", out.Attempts))
		if out.Rejected > 0 {
			attrs = append(attrs, slog.Int("rejected", out.Rejected))
		}
	}
	attrs = append(attrs, slog.String("id", l.id.String()), slog.String("network", q.Network), slog.String("inbound", l.inbound), slog.Int64("elapsed_ms", time.Since(l.started).Milliseconds()))
	if l.session != 0 {
		attrs = append(attrs, slog.String("session", l.session.String()))
	}
	if logger.Enabled(s.ctx, slog.LevelInfo) {
		attrs = append(attrs, logUser(q.User), slog.String("destination", destination(q)))
		if out.Rule != "" {
			attrs = append(attrs, slog.String("rule", out.Rule))
		}
		if out.RuleSet != "" {
			attrs = append(attrs, slog.String("rule_set", out.RuleSet))
		}
		if out.Action != "" && out.Action != "reject" {
			attrs = append(attrs, slog.String("outbound", out.Action))
		}
	}
	logger.LogAttrs(s.ctx, level, msg, attrs...)
}

func (l connectionLog) closed(network string, up, down uint64, reason string) {
	if logging.DebugEnabled() {
		l.id.Debug("connection.closed", slog.String("network", network), slog.Int64("duration_ms", time.Since(l.started).Milliseconds()), slog.Uint64("upload_bytes", up), slog.Uint64("download_bytes", down), slog.String("reason", reason))
	}
}
