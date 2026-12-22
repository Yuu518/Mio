package snell

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"

	"mio/adapter"
	"mio/test/client"
)

type initFrame struct {
	net.Conn
	data []byte
}

func (f *initFrame) Write(p []byte) (int, error) {
	f.data = p
	return len(p), nil
}

func TestQUICCurrentUser(t *testing.T) {
	const key = "current-user-test"
	p := &quicProxy{users: adapter.Credentials{Users: map[int64]adapter.Credential{7: {Key: key}}}}
	job := &quicInit{proxy: p, parent: t.Context()}
	q := &quicConn{user: 7, key: key, target: "127.0.0.1:443"}
	for _, target := range []string{q.target, "127.0.0.1:8443"} {
		frame := new(initFrame)
		if _, err := testclient.SnellQUIC(frame, netip.MustParseAddrPort(target), key, "", []byte("payload")); err != nil {
			t.Fatal(err)
		}
		_, id, dst, data := job.parse(q, frame.data)
		if id != 7 || dst != target || string(data) != "payload" {
			t.Fatal(id, dst, string(data))
		}
	}
	q.active.Store(int64(time.Since(quicEpoch) - snell.QUICProxySessionIdleTimeout - time.Second))
	if q.touch() {
		t.Fatal("expired session refreshed")
	}
}

type delayedInit struct {
	quicService
	started chan struct{}
	resume  chan struct{}
}

func (d *delayedInit) ParseQUICProxyInit(data []byte) (*snell.QUICProxySession, []byte, error) {
	select {
	case d.started <- struct{}{}:
	default:
	}
	<-d.resume
	return snell.NewQUICProxySession(nil, M.ParseSocksaddr("127.0.0.1:443"), nil), []byte{data[1]}, nil
}

func TestQUICInitQueue(t *testing.T) {
	for _, replace := range []bool{false, true} {
		s := new(quicSessions)
		d := &delayedInit{started: make(chan struct{}, 1), resume: make(chan struct{})}
		resume := sync.OnceFunc(func() { close(d.resume) })
		defer resume()
		got := make(chan byte, 4)
		p := &quicProxy{sessions: s, service: d, single: 7}
		p.handle.Packet = func(ctx context.Context, id int64, _ netip.Addr, local adapter.Datagrams) error {
			for range 2 {
				var b [1]byte
				if _, _, err := local.ReadFrom(b[:]); err != nil {
					return err
				}
				got <- b[0]
			}
			return nil
		}
		handle := p.packet(t.Context(), nil)
		src := netip.MustParseAddrPort("127.0.0.1:10000")
		active := netip.MustParseAddrPort("127.0.0.1:10001")
		ctx, cancel := context.WithCancel(t.Context())
		q := &quicConn{sessions: s, src: active, ctx: ctx, cancel: cancel, packets: make(chan *buf.Buffer, 1)}
		q.active.Store(int64(time.Since(quicEpoch)))
		s.active[active] = q
		initial := make([]byte, 100)
		initial[1] = 17
		if err := handle(src, initial); err != nil {
			t.Fatal(err)
		}
		select {
		case <-d.started:
		case <-time.After(time.Second):
			t.Fatal("init did not start")
		}
		handle(src, initial)
		clear(initial)
		handle(src, []byte{0x40})
		handle(active, []byte{0x41})
		select {
		case packet := <-q.packets:
			if packet.Byte(0) != 0x41 {
				t.Fatal("wrong packet")
			}
			packet.Release()
		default:
			t.Fatal("active session stalled")
		}
		q.Close()
		s.mu.Lock()
		count := len(s.pending[src].packets)
		s.mu.Unlock()
		if count != 2 {
			t.Fatal("unexpected pending count", count)
		}
		if replace {
			for i := range quicPendingSources + 4 {
				addr := netip.AddrPortFrom(src.Addr(), uint16(11000+i))
				handle(addr, initial)
			}
			for range quicPendingPackets {
				handle(src, []byte{0x42})
			}
			s.mu.Lock()
			sources, workers, packets := len(s.pending), s.workers, len(s.pending[src].packets)
			s.mu.Unlock()
			if sources > quicPendingSources || workers > 4 || packets != quicPendingPackets {
				t.Fatal(sources, workers, packets)
			}
			next := &quicProxy{sessions: s, single: 7}
			next.packet(t.Context(), nil)
		}
		resume()
		deadline := time.Now().Add(time.Second)
		for {
			s.mu.Lock()
			done := s.workers == 0 && len(s.pending) == 0
			stale := s.active[src] != nil
			s.mu.Unlock()
			if done {
				if replace && stale {
					t.Fatal("stale session installed")
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("init queue did not drain")
			}
			time.Sleep(time.Millisecond)
		}
		if replace {
			if len(got) != 0 {
				t.Fatal("old service forwarded pending data")
			}
			continue
		}
		for _, want := range []byte{17, 0x40} {
			select {
			case value := <-got:
				if value != want {
					t.Fatal("out of order", value, want)
				}
			case <-time.After(time.Second):
				t.Fatal("missing queued packet")
			}
		}
	}
}
