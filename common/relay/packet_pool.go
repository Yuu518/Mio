package relay

const (
	smallPacket = 256
	largePacket = 1536
)

type PacketPool struct {
	small, large chan []byte
}

func (p *PacketPool) init(budget int64) {
	p.small = make(chan []byte, budget/4/smallPacket)
	p.large = make(chan []byte, budget/4*3/largePacket)
}

func (b *Buffers) Packets() *PacketPool {
	i := b.next.Add(1) - 1
	return &b.packets[i%uint32(len(b.packets))]
}

func PacketSize(n int) int {
	switch {
	case n <= smallPacket:
		return smallPacket
	case n <= largePacket:
		return largePacket
	default:
		return n
	}
}

func (p *PacketPool) Take(n int) []byte {
	switch PacketSize(n) {
	case smallPacket:
		return take(p.small, smallPacket)[:n]
	case largePacket:
		return take(p.large, largePacket)[:n]
	default:
		return make([]byte, n)
	}
}

func (p *PacketPool) Put(data []byte) {
	switch cap(data) {
	case smallPacket:
		put(p.small, data[:cap(data)])
	case largePacket:
		put(p.large, data[:cap(data)])
	}
}
