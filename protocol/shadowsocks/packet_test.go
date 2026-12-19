package shadowsocks

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"mio/config"
	"mio/protocol"
)

type packetWire struct {
	net.Conn
	data []byte
}

func (w *packetWire) Write(data []byte) (int, error) {
	w.data = bytes.Clone(data)
	return len(data), nil
}

func (w *packetWire) Read(data []byte) (int, error) {
	return copy(data, w.data), nil
}

type replyWire struct {
	net.PacketConn
	wire *packetWire
}

func (w replyWire) WriteTo(data []byte, _ net.Addr) (int, error) {
	return w.wire.Write(data)
}

func TestUDP2022SessionLifecycle(t *testing.T) {
	for _, size := range []int{16, 32} {
		method := fmt.Sprintf("2022-blake3-aes-%d-gcm", 8*size)
		t.Run(method, func(t *testing.T) {
			key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, size)) }
			client, err := (Adapter{}).Client(config.Proxy{Method: method, Password: key(1) + ":" + key(2)})
			if err != nil {
				t.Fatal(err)
			}
			wire := new(packetWire)
			dst := netip.MustParseAddrPort("[2001:db8::7]:53")
			c, err := client.UDP(wire, dst)
			if err != nil {
				t.Fatal(err)
			}
			src := netip.MustParseAddrPort("192.0.2.1:1234")
			arrived := make(chan protocol.Datagrams, 1)
			done := make(chan struct{})
			defer close(done)
			handle := protocol.Handle{Packet: func(ctx context.Context, uid int64, ip netip.Addr, local protocol.Datagrams) error {
				if uid != 7 || ip != src.Addr() {
					t.Error("incorrect UDP identity")
				}
				select {
				case arrived <- local:
				case <-done:
				}
				<-done
				return nil
			}}
			s, err := newUDP2022(size, key(1), []int64{7}, []string{key(2)}, handle)
			if err != nil {
				t.Fatal(err)
			}
			defer s.retire()
			deliver := s.packet(t.Context(), replyWire{wire: wire})
			payload := []byte("query")
			send := func() []byte {
				t.Helper()
				if _, err := c.Write(payload); err != nil {
					t.Fatal(err)
				}
				packet := bytes.Clone(wire.data)
				if err := deliver(src, wire.data); err != nil {
					t.Fatal(err)
				}
				return packet
			}
			receive := func() protocol.Datagrams {
				t.Helper()
				select {
				case local := <-arrived:
					return local
				case <-time.After(time.Second):
					t.Fatal("UDP session did not start")
					return nil
				}
			}
			check := func(local protocol.Datagrams) {
				t.Helper()
				data := make([]byte, 16384)
				n, addr, err := local.ReadFrom(data)
				if err != nil || addr != dst.String() || !bytes.Equal(data[:n], payload) {
					t.Fatal(n, addr, err)
				}
				if _, err := local.WriteTo(payload, addr); err != nil {
					t.Fatal(err)
				}
				n, err = c.Read(data)
				if err != nil || !bytes.Equal(data[:n], payload) {
					t.Fatal(n, err)
				}
			}
			packet := send()
			first := receive()
			check(first)
			first.Close()
			if err := deliver(src, bytes.Clone(packet)); err == nil {
				t.Fatal("duplicate packet reopened an idle session")
			}
			send()
			second := receive()
			first.Close()
			check(second)
			payload = bytes.Repeat([]byte{7}, 8192)
			send()
			check(second)
			s.retire()
			if err := deliver(src, packet); !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
			if _, _, err := second.ReadFrom(nil); !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
		})
	}
}

type packetSource struct {
	N.PacketConn
	packets     []*buf.Buffer
	next        int
	ready       chan struct{}
	initialized bool
	fallback    bool
}

func (p *packetSource) Close() error { return nil }

func (p *packetSource) InitializeReadWaiter(N.ReadWaitOptions) bool {
	p.initialized = true
	return p.fallback
}

func (p *packetSource) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	if p.next == len(p.packets) {
		close(p.ready)
		return nil, M.Socksaddr{}, io.EOF
	}
	i := p.next
	p.next++
	dst := M.ParseSocksaddr("127.0.0.1:53")
	if i == 2 {
		dst = M.ParseSocksaddr("[::1]:5353")
	}
	return p.packets[i], dst, nil
}

func (p *packetSource) ReadPacket(dst *buf.Buffer) (M.Socksaddr, error) {
	if !p.fallback {
		close(p.ready)
		return M.Socksaddr{}, errors.New("unexpected packet copy")
	}
	b, addr, err := p.WaitReadPacket()
	if err != nil {
		return addr, err
	}
	defer b.Release()
	_, err = dst.Write(b.Bytes())
	return addr, err
}

func TestPacketQueueOwnership(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		for _, drain := range []bool{false, true} {
			src := &packetSource{ready: make(chan struct{}), fallback: fallback}
			for i := range 8 {
				b := buf.NewSize(128)
				b.Write([]byte{byte(i), 42})
				src.packets = append(src.packets, b)
			}
			d := new(dispatcher)
			h := d.handler(protocol.Handle{Packet: func(ctx context.Context, id int64, ip netip.Addr, q protocol.Datagrams) error {
				<-src.ready
				if !src.initialized || src.next != 8 {
					t.Fatal("reader did not consume all packets", src.initialized, src.next)
				}
				if !fallback && (src.packets[0].Len() != 2 || src.packets[4].Len() != 0) {
					t.Fatal("queue did not retain only the first four packets")
				}
				if !drain {
					return nil
				}
				data := make([]byte, 2)
				for i, want := range []string{"127.0.0.1:53", "", "[::1]:5353", "127.0.0.1:53"} {
					if i == 1 {
						if _, _, err := q.ReadFrom(data[:1]); !errors.Is(err, io.ErrShortBuffer) {
							t.Fatal(err)
						}
						continue
					}
					n, addr, err := q.ReadFrom(data)
					if err != nil || n != 2 || addr != want || data[0] != byte(i) || data[1] != 42 {
						t.Fatal(i, n, addr, data, err)
					}
				}
				if _, _, err := q.ReadFrom(data); !errors.Is(err, net.ErrClosed) {
					t.Fatal(err)
				}
				return nil
			}})
			ctx := auth.ContextWithUser(context.WithValue(t.Context(), parentKey{}, t.Context()), int64(1))
			if err := h.NewPacketConnection(ctx, src, M.Metadata{}); err != nil {
				t.Fatal(err)
			}
			for i, b := range src.packets {
				if b.Len() != 0 {
					t.Fatal("unreleased packet", i)
				}
			}
		}
	}
}

type replySink struct {
	packetSource
	first *buf.Buffer
}

func (*replySink) FrontHeadroom() int { return 48 }
func (*replySink) RearHeadroom() int  { return 16 }

func (s *replySink) WritePacket(b *buf.Buffer, dst M.Socksaddr) error {
	defer b.Release()
	if b.Len() < 4096 {
		if s.first == nil {
			s.first = b
		} else if b != s.first {
			return errors.New("unexpected reply buffer replacement")
		}
	} else if b == s.first {
		return errors.New("oversized reply kept in reusable buffer")
	}
	if b.Len() == 0 || b.Byte(0) != byte(dst.Port) || !bytes.Equal(b.Bytes(), bytes.Repeat([]byte{byte(dst.Port)}, b.Len())) {
		return errors.New("unexpected reply payload or address")
	}
	h := b.ExtendHeader(s.FrontHeadroom())
	if dst.Port == 53 && !bytes.Equal(h, make([]byte, len(h))) {
		return errors.New("stale DNS padding")
	}
	b.Extend(s.RearHeadroom())
	for i := range b.Bytes() {
		b.Bytes()[i] = 1
	}
	if dst.Port == 7 {
		return io.ErrClosedPipe
	}
	return nil
}

func TestPacketReplyReuse(t *testing.T) {
	sink := &replySink{}
	sink.ready = make(chan struct{})
	d := new(dispatcher)
	h := d.handler(protocol.Handle{Packet: func(_ context.Context, _ int64, _ netip.Addr, q protocol.Datagrams) error {
		write := func(address string, size int, want error) {
			dst := M.ParseSocksaddr(address)
			data := bytes.Repeat([]byte{byte(dst.Port)}, size)
			n, err := q.WriteTo(data, address)
			if !errors.Is(err, want) || err == nil && n != size || err != nil && n != 0 || !bytes.Equal(data, bytes.Repeat([]byte{byte(dst.Port)}, size)) {
				t.Errorf("write to %s: %d bytes, %v", address, n, err)
			}
		}
		write("127.0.0.1:7", 16, io.ErrClosedPipe)
		write("[::1]:53", 64, nil)
		write("127.0.0.1:443", 8192, nil)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { write("127.0.0.1:443", 1200, nil) })
			wg.Go(func() { write("[::1]:53", 64, nil) })
		}
		wg.Wait()
		return nil
	}})
	ctx := auth.ContextWithUser(context.WithValue(t.Context(), parentKey{}, t.Context()), int64(1))
	if err := h.NewPacketConnection(ctx, sink, M.Metadata{}); err != nil {
		t.Fatal(err)
	}
}
