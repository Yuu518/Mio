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
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing/common/buf"

	"mio/adapter"
	"mio/common/expiringmap"
)

type service2022 struct {
	mu      sync.Mutex
	codec   *ss2022.UDPServer
	key     []byte
	salts   ss2022.SaltPool
	header  int
	single  int64
	handle  adapter.Handle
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
	room     zerocopy.Headroom
}

type channel2022 struct {
	inbox
	server  *service2022
	state   *state2022
	id      uint64
	pc      net.PacketConn
	source  netip.AddrPort
	last    conn.Addr
	target  string
	address string
	dst     netip.AddrPort
	reply   []byte
}

const (
	smallPacketSize  = 256
	mtuPacketSize    = 1536
	mediumPacketSize = 4096
	largePacketSize  = 16384
	maxPacketSize    = 65536
)

var (
	smallPackets  = framePool(smallPacketSize)
	mtuPackets    = framePool(mtuPacketSize)
	mediumPackets = framePool(mediumPacketSize)
	largePackets  = framePool(largePacketSize)
	maxPackets    = framePool(maxPacketSize)
)

func packetPool(n int) (*sync.Pool, int) {
	switch {
	case n <= smallPacketSize:
		return smallPackets, smallPacketSize
	case n <= mtuPacketSize:
		return mtuPackets, mtuPacketSize
	case n <= mediumPacketSize:
		return mediumPackets, mediumPacketSize
	case n <= largePacketSize:
		return largePackets, largePacketSize
	case n <= maxPacketSize:
		return maxPackets, maxPacketSize
	default:
		return nil, n
	}
}

func (q *channel2022) enqueue(data []byte, dst conn.Addr) {
	pool, size := packetPool(len(data))
	if !q.reserve(size) {
		return
	}
	if !q.last.Equals(dst) || q.target == "" {
		q.last, q.target = dst, dst.String()
	}
	var packet packetBuffer
	if pool != nil {
		b := pool.Get().(*frame2022)
		b.data = b.data[:len(data)]
		copy(b.data, data)
		packet = b
	} else {
		b := buf.NewSize(len(data))
		b.Write(data)
		packet = b
	}
	q.packets <- input{packet, q.target}
}

func newService2022(size int, server string, ids []int64, values []string, handle adapter.Handle) (*service2022, error) {
	decode := func(value string) ([]byte, error) {
		key, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || len(key) != size || base64.StdEncoding.EncodeToString(key) != value {
			return nil, fmt.Errorf("expected %d-byte Base64 key", size)
		}
		return key, nil
	}
	s := &service2022{
		header: size + ss2022.TCPRequestFixedLengthHeaderLength + shadowaead.Overhead,
		handle: handle,
		active: make(map[uint64]*channel2022),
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
		s.key = key
		s.single = ids[0]
		s.codec = ss2022.NewUDPServer(0, user, ss2022.ServerIdentityCipherConfig{}, ss2022.PadPlainDNS)
		return s, nil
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
	s.key = key
	s.header += ss2022.IdentityHeaderLength
	s.codec = ss2022.NewUDPServer(0, ss2022.UserCipherConfig{}, identity, ss2022.PadPlainDNS)
	s.codec.ReplaceUserLookupMap(users)
	return s, nil
}

func (s *service2022) user(name string) (int64, error) {
	if s.single != 0 {
		return s.single, nil
	}
	return strconv.ParseInt(name, 10, 64)
}

func (s *service2022) packet(ctx context.Context, pc net.PacketConn) adapter.PacketHandler {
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
			user, err := s.user(name)
			if err != nil {
				return err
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
			q = &channel2022{inbox: newInbox(), server: s, state: state, id: id, pc: pc, source: src}
			s.active[id] = q
			go q.run(ctx)
		}
		q.enqueue(data[start:start+size], dst)
		return nil
	}
}

func (s *service2022) retire() {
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
	q.server.handle.Packet(adapter.WithSourcePort(ctx, q.source.Port()), q.state.user, q.source.Addr().Unmap(), q)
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
	state := q.state
	state.writeMu.Lock()
	defer state.writeMu.Unlock()
	if address != q.address || address == "" {
		addr, err := netip.ParseAddrPort(address)
		if err != nil {
			return 0, err
		}
		q.address, q.dst = address, addr
	}
	if state.packer == nil {
		var err error
		state.packer, err = state.unpacker.NewPacker()
		if err != nil {
			return 0, err
		}
		state.room = state.packer.ServerPackerInfo().Headroom
	}
	room := state.room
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
	if q.dst.Port() == 53 {
		clear(b[:room.Front])
	}
	copy(b[room.Front:], data)
	start, size, err := state.packer.PackInPlace(b, q.dst, room.Front, len(data), 65507)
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
