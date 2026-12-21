package route

import (
	"context"
	"net"
	"time"

	"mio/common/bittorrent"
	"mio/common/relay"
	logging "mio/log"
	"mio/service/accounting"
)

type Stream struct {
	Buffers         *relay.Buffers
	Counter         *accounting.Counter
	Bandwidth       *relay.Bandwidth
	Idle, HalfClose time.Duration
	FrameSize       int
	BlockBitTorrent bool
	Connected       func(net.Conn, net.Conn) (net.Conn, error)
	Dial            func(bool) (net.Conn, error)
	Closed          func(string, uint64, uint64, string)
}

func (s Stream) Relay(ctx context.Context, cancel context.CancelFunc, local net.Conn) error {
	var early bool
	block := s.BlockBitTorrent
	if src, ok := local.(interface{ HasInitialPayload() bool }); ok {
		early = src.HasInitialPayload()
	}
	var total relay.Totals
	var err error
	pending := false
	if block && early && s.Connected == nil {
		if src, ok := local.(interface{ InitialPayload() []byte }); ok {
			data := src.InitialPayload()
			pending, err = bittorrent.CheckInitial(data)
			if err != nil {
				if logging.DebugEnabled() {
					s.Closed("tcp", 0, 0, logging.Reason(err))
				}
				return err
			}
			block = len(data) == 0
		}
	}
	if pending {
		dial := func() (net.Conn, error) { return s.Dial(early) }
		err = s.Buffers.TransferPending(ctx, local, dial, cancel, s.Counter, s.Bandwidth, s.Idle, s.HalfClose, s.FrameSize, &total)
	} else {
		var remote net.Conn
		remote, err = s.Dial(early)
		if err != nil {
			return err
		}
		if s.Connected != nil {
			local, err = s.Connected(local, remote)
			if err != nil {
				remote.Close()
				return err
			}
		}
		err = s.Buffers.Transfer(ctx, local, remote, s.Counter, s.Bandwidth, s.Idle, s.HalfClose, s.FrameSize, block, &total)
	}
	if logging.DebugEnabled() {
		s.Closed("tcp", total.Upload, total.Download, logging.Reason(err))
	}
	return err
}
