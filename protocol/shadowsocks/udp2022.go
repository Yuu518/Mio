package shadowsocks

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/database64128/shadowsocks-go/conn"
	"github.com/database64128/shadowsocks-go/ss2022"
	"github.com/database64128/shadowsocks-go/zerocopy"
	"github.com/sagernet/sing/common/buf"

	"mio/expiringmap"
	"mio/protocol"
)

type udp2022 struct {
	mu      sync.Mutex
	codec   *ss2022.UDPServer
	single  int64
	handle  protocol.Handle
	active  map[uint64]*channel2022
	idle    *expiringmap.Map[uint64, *state2022]
	stop    func() bool
	retired bool
}

type state2022 struct {
	user     int64
	unpacker zerocopy.ServerUnpacker
	writeMu  sync.Mutex
	packer   zerocopy.ServerPacker
}

type channel2022 struct {
	inbox
	server *udp2022
	state  *state2022
	id     uint64
	pc     net.PacketConn
	source netip.AddrPort
	last   conn.Addr
	target string
	reply  []byte
}

func newUDP2022(size int, server string, ids []int64, values []string, handle protocol.Handle) (*udp2022, error) {
	decode := func(value string) ([]byte, error) {
		key, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || len(key) != size || base64.StdEncoding.EncodeToString(key) != value {
			return nil, fmt.Errorf("expected %d-byte Base64 key", size)
		}
		return key, nil
	}
	if server == "" {
		key, err := decode(values[0])
		if err != nil {
			return nil, err
		}
		user, err := ss2022.NewUserCipherConfig(key, true)
		if err != nil {
			return nil, err
		}
		codec := ss2022.NewUDPServer(0, user, ss2022.ServerIdentityCipherConfig{}, ss2022.PadPlainDNS)
		return &udp2022{codec: codec, single: ids[0], handle: handle, active: make(map[uint64]*channel2022)}, nil
	}
	key, err := decode(server)
	if err != nil {
		return nil, err
	}
	identity, err := ss2022.NewServerIdentityCipherConfig(key, true)
	if err != nil {
		return nil, err
	}
	users := make(ss2022.UserLookupMap, len(ids))
	for i, id := range ids {
		key, err := decode(values[i])
		if err != nil {
			return nil, err
		}
		user, err := ss2022.NewServerUserCipherConfig(strconv.FormatInt(id, 10), key, true)
		if err != nil {
			return nil, err
		}
		users[ss2022.PSKHash(key)] = user
	}
	codec := ss2022.NewUDPServer(0, ss2022.UserCipherConfig{}, identity, ss2022.PadPlainDNS)
	codec.ReplaceUserLookupMap(users)
	return &udp2022{codec: codec, handle: handle, active: make(map[uint64]*channel2022)}, nil
}

func (s *udp2022) packet(ctx context.Context, pc net.PacketConn) protocol.PacketHandler {
	s.mu.Lock()
	if s.stop == nil && !s.retired {
		s.stop = context.AfterFunc(ctx, s.retire)
	}
	s.mu.Unlock()
	return func(src netip.AddrPort, data []byte) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.retired || ctx.Err() != nil {
			return net.ErrClosed
		}
		id, err := s.codec.SessionInfo(data)
		if err != nil {
			return err
		}
		q := s.active[id]
		var state *state2022
		if q != nil {
			state = q.state
		} else if s.idle != nil {
			state, _ = s.idle.Get(id)
		}
		if state == nil {
			unpacker, name, err := s.codec.NewUnpacker(data, id)
			if err != nil {
				return err
			}
			user := s.single
			if user == 0 {
				user, err = strconv.ParseInt(name, 10, 64)
				if err != nil {
					return err
				}
			}
			state = &state2022{user: user, unpacker: unpacker}
		}
		dst, start, size, err := state.unpacker.UnpackInPlace(data, src, 0, len(data))
		if err != nil {
			return err
		}
		if q == nil || q.source != src {
			if q != nil {
				close(q.packets)
			} else if s.idle != nil {
				s.idle.Delete(id)
			}
			q = &channel2022{inbox: inbox{make(chan input, 4)}, server: s, state: state, id: id, pc: pc, source: src}
			s.active[id] = q
			go q.run(ctx)
		}
		if len(q.packets) < cap(q.packets) {
			if !q.last.Equals(dst) {
				q.last, q.target = dst, dst.String()
			}
			b := buf.NewSize(size)
			b.Write(data[start : start+size])
			q.packets <- input{b, q.target}
		}
		return nil
	}
}

func (s *udp2022) retire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired {
		return
	}
	s.retired = true
	if s.stop != nil {
		s.stop()
	}
	for _, q := range s.active {
		close(q.packets)
	}
	s.active = nil
	if s.idle != nil {
		s.idle.Close()
	}
}

func (q *channel2022) run(ctx context.Context) {
	defer q.drain()
	defer q.Close()
	q.server.handle.Packet(protocol.WithSourcePort(ctx, q.source.Port()), q.state.user, q.source.Addr().Unmap(), q)
}

func (q *channel2022) Close() error {
	s := q.server
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[q.id] == q {
		delete(s.active, q.id)
		close(q.packets)
		if s.idle == nil {
			s.idle = expiringmap.New[uint64, *state2022]()
		}
		s.idle.Set(q.id, q.state, time.Now().Add(2*time.Minute))
	}
	return nil
}

func (q *channel2022) WriteTo(data []byte, address string) (int, error) {
	addr, err := netip.ParseAddrPort(address)
	if err != nil {
		return 0, err
	}
	state := q.state
	state.writeMu.Lock()
	defer state.writeMu.Unlock()
	if state.packer == nil {
		state.packer, err = state.unpacker.NewPacker()
		if err != nil {
			return 0, err
		}
	}
	room := state.packer.ServerPackerInfo().Headroom
	if q.reply == nil {
		q.reply = make([]byte, 4096)
	}
	b := q.reply
	if size := room.Front + len(data) + room.Rear; size > len(b) {
		b = buf.Get(size)
		if b == nil {
			return 0, fmt.Errorf("UDP reply too large: %d", size)
		}
		defer buf.Put(b)
	}
	if addr.Port() == 53 {
		clear(b[:room.Front])
	}
	copy(b[room.Front:], data)
	start, size, err := state.packer.PackInPlace(b, addr, room.Front, len(data), 65507)
	if err != nil {
		return 0, err
	}
	packet := b[start : start+size]
	if udp, ok := q.pc.(*net.UDPConn); ok {
		_, err = udp.WriteToUDPAddrPort(packet, q.source)
	} else {
		_, err = q.pc.WriteTo(packet, net.UDPAddrFromAddrPort(q.source))
	}
	if err != nil {
		return 0, err
	}
	return len(data), nil
}
