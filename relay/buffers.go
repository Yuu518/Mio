package relay

import (
	"errors"
	"sync/atomic"
)

const (
	Small = 8 << 10
	Large = 64 << 10
	Bulk  = 128 << 10
)

type Buffers struct {
	small, large, bulk chan []byte
	spare              atomic.Int64
	packets            [16]PacketPool
	next               atomic.Uint32
}

func NewBuffers(streams int, budget, idle int64) (*Buffers, error) {
	reserve := int64(streams) * 2 * Small
	if budget < reserve || idle < 0 || idle > budget {
		return nil, errors.New("relay buffer budget must cover 16 KiB per stream and the idle pool")
	}
	b := &Buffers{
		small: make(chan []byte, min(int64(streams)*2, idle/8*3/Small)),
		large: make(chan []byte, min(int64(streams)*2, idle/4/Large)),
		bulk:  make(chan []byte, min(int64(streams)*2, idle/4/Bulk)),
	}
	packetBudget := min(idle/8, int64(streams)*8*largePacket)
	for i := range b.packets {
		b.packets[i].init(packetBudget / int64(len(b.packets)))
	}
	b.spare.Store((budget - reserve) / Large)
	return b, nil
}

func take(pool chan []byte, n int) []byte {
	select {
	case b := <-pool:
		return b
	default:
		return make([]byte, n)
	}
}

func put(pool chan []byte, b []byte) {
	select {
	case pool <- b:
	default:
	}
}

func (b *Buffers) promote(buf []byte) []byte {
	if len(buf) == Bulk {
		return buf
	}
	if b.spare.Add(-1) < 0 {
		b.spare.Add(1)
		return buf
	}
	if len(buf) == Large {
		put(b.large, buf)
		return take(b.bulk, Bulk)
	}
	put(b.small, buf)
	return take(b.large, Large)
}

func (b *Buffers) release(buf []byte) {
	switch len(buf) {
	case Bulk:
		put(b.bulk, buf)
		b.spare.Add(2)
	case Large:
		put(b.large, buf)
		b.spare.Add(1)
	case Small:
		put(b.small, buf)
	}
}
