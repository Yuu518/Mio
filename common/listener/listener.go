package listener

import (
	"net"
	"sync"

	"mio/adapter"
)

type Port struct {
	Conn     *net.UDPConn
	Listener adapter.Listener
	done     chan struct{}
	once     sync.Once
}

func (p *Port) Close() {
	p.once.Do(func() {
		close(p.done)
		if p.Listener != nil {
			p.Listener.Close()
		} else {
			p.Conn.Close()
		}
	})
}
