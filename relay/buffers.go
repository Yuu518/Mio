package relay

import (
	"errors"
	"sync/atomic"
)

const (
	Small  = 8 << 10
	medium = 32 << 10
	Large  = 64 << 10
	Bulk   = 128 << 10
)

type Buffers struct {
	small, medium, large, bulk chan []byte
	spare                      atomic.Int64
	promotionReserve           int64
	packets                    [16]PacketPool
	next                       atomic.Uint32
	chunkReaders               atomic.Int64
}

func NewBuffers(streams int, budget, idle int64) (*Buffers, error) {
	reserve := int64(streams) * 2 * Small
	if budget < reserve || idle < 0 || idle > budget {
		return nil, errors.New("relay buffer budget must cover 16 KiB per stream and the idle pool")
	}
	b := &Buffers{
		small:            make(chan []byte, min(int64(streams)*2, idle/4/Small)),
		medium:           make(chan []byte, min(int64(streams), idle/8/medium)),
		large:            make(chan []byte, min(int64(streams)*2, idle/4/Large)),
		bulk:             make(chan []byte, min(int64(streams)*2, idle/4/Bulk)),
		promotionReserve: (budget - reserve) / 2,
	}
	packetBudget := min(idle/8, int64(streams)*8*largePacket)
	for i := range b.packets {
		b.packets[i].init(packetBudget / int64(len(b.packets)))
	}
	b.spare.Store(budget - reserve)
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

func (b *Buffers) claim(size int, reserve int64) bool {
	if b.spare.Add(-int64(size)) >= reserve {
		return true
	}
	b.spare.Add(int64(size))
	return false
}

func (b *Buffers) download() []byte {
	if b.claim(medium-Small, b.promotionReserve) {
		return take(b.medium, medium)
	}
	return take(b.small, Small)
}

func (b *Buffers) promote(buf []byte) []byte {
	size, pool := Large, b.large
	if len(buf) == Large {
		size, pool = Bulk, b.bulk
	}
	if len(buf) >= size {
		return buf
	}
	if !b.claim(size-len(buf), 0) {
		if len(buf) != Small || !b.claim(medium-Small, 0) {
			return buf
		}
		size, pool = medium, b.medium
	}
	b.recycle(buf)
	return take(pool, size)
}

func (b *Buffers) recycle(buf []byte) {
	switch len(buf) {
	case Bulk:
		put(b.bulk, buf)
	case Large:
		put(b.large, buf)
	case medium:
		put(b.medium, buf)
	case Small:
		put(b.small, buf)
	}
}

func (b *Buffers) release(buf []byte) {
	b.recycle(buf)
	if len(buf) > Small {
		b.spare.Add(int64(len(buf) - Small))
	}
}
