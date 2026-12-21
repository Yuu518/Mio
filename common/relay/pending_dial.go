package relay

import (
	"context"
	"net"
	"time"

	"mio/common/bittorrent"
	"mio/service/accounting"
)

type pendingDial struct {
	dial   func() (net.Conn, error)
	cancel context.CancelFunc
	ready  chan net.Conn
}

func (buffers *Buffers) TransferPending(ctx context.Context, local net.Conn, dial func() (net.Conn, error), cancel context.CancelFunc, c *accounting.Counter, b *Bandwidth, idle, half time.Duration, frameSize int, total *Totals) error {
	p := &pendingDial{dial, cancel, make(chan net.Conn)}
	return buffers.transfer(ctx, local, nil, c, b, idle, half, frameSize, true, total, p)
}

func (p *pendingDial) inspect(ctx context.Context, local net.Conn, up direction, cancel context.CancelCauseFunc) (net.Conn, error) {
	var remote net.Conn
	write := func(data []byte) error {
		if remote != nil {
			return up.write(ctx, remote.Write, data)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		conn, err := p.dial()
		if err != nil {
			return err
		}
		select {
		case p.ready <- conn:
			remote = conn
		case <-ctx.Done():
			conn.Close()
			return ctx.Err()
		}
		return up.write(ctx, conn.Write, data)
	}
	prefix := bittorrent.NewPrefix(write, cancel)
	var buf [bittorrent.HandshakeSize]byte
	for !prefix.Allowed() {
		n, err := local.Read(buf[:])
		if n > 0 {
			forward, e := prefix.Forward(buf[:n])
			if e != nil {
				return nil, e
			}
			if forward {
				if e = write(buf[:n]); e != nil {
					return nil, e
				}
			}
		}
		if err != nil {
			if e := prefix.Flush(); e != nil {
				return nil, e
			}
			return remote, err
		}
	}
	return remote, nil
}
