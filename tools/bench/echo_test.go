package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"mio/config"
	"mio/protocol"
	"mio/protocol/builtin"
)

type timedUDP struct{ protocol.Datagrams }

type timedReader struct {
	timedUDP
	reader protocol.DatagramReader
}

func (c timedReader) ReadDatagram() (protocol.DatagramBuffer, string, error) {
	b, addr, err := c.reader.ReadDatagram()
	if err == nil && len(b.Bytes()) == 1200 {
		binary.BigEndian.PutUint64(b.Bytes()[32:], uint64(time.Now().UnixNano()))
	}
	return b, addr, err
}

func (c timedUDP) ReadFrom(p []byte) (int, string, error) {
	n, addr, err := c.Datagrams.ReadFrom(p)
	if err == nil && n == 1200 {
		binary.BigEndian.PutUint64(p[32:], uint64(time.Now().UnixNano()))
	}
	return n, addr, err
}

func (c timedUDP) WriteTo(p []byte, addr string) (int, error) {
	if len(p) == 1200 {
		binary.BigEndian.PutUint64(p[48:], uint64(time.Now().UnixNano()))
	}
	return c.Datagrams.WriteTo(p, addr)
}

type echoAdapter struct{ protocol.Adapter }

func (a echoAdapter) New(in config.Inbound, credentials protocol.Credentials, handle protocol.Handle) (*protocol.Server, error) {
	next := handle.Packet
	handle.Packet = func(ctx context.Context, id int64, src netip.Addr, d protocol.Datagrams) error {
		if reader, ok := d.(protocol.DatagramReader); ok {
			return next(ctx, id, src, timedReader{timedUDP{d}, reader})
		}
		return next(ctx, id, src, timedUDP{d})
	}
	return a.Adapter.New(in, credentials, handle)
}

func echoLookup(name string) (protocol.Adapter, error) {
	a, err := builtin.Lookup(name)
	if err != nil || name != "shadowsocks" {
		return a, err
	}
	return echoAdapter{a}, nil
}

type echoWindow struct {
	sum   [4]int64
	count uint64
	hist  [5001]uint32
}

type echoRequest struct {
	seq  uint64
	sent time.Time
}

func (w *echoWindow) exchange(ctx context.Context, c net.PacketConn, dst net.Addr, first, end time.Time, opts echoOptions, out, in []byte, traffic *usage, progress *atomic.Uint64) error {
	var pending [32]echoRequest
	var seq uint64
	next := first
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var deadline time.Time
		available := false
		for i := range pending[:opts.window] {
			req := &pending[i]
			if req.seq == 0 {
				if opts.pps == 0 {
					if !time.Now().Before(end) {
						continue
					}
				} else if !next.Before(end) || time.Now().Before(next) {
					available = true
					continue
				}
				seq++
				req.seq = seq
				binary.BigEndian.PutUint64(out[24:], seq)
				req.sent = time.Now()
				if err := c.SetWriteDeadline(req.sent.Add(300 * time.Millisecond)); err != nil {
					return err
				}
				if n, err := c.WriteTo(out, dst); err != nil || n != len(out) {
					return errors.Join(io.ErrShortWrite, err)
				}
				traffic.Up += uint64(len(out))
				if opts.pps > 0 {
					next = first.Add(time.Duration(seq) * time.Second / time.Duration(opts.pps))
				}
			}
			if req.seq != 0 {
				until := req.sent.Add(300 * time.Millisecond)
				if deadline.IsZero() || until.Before(deadline) {
					deadline = until
				}
			}
		}
		scheduled := available && next.Before(end)
		if deadline.IsZero() && scheduled {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Until(next)):
				continue
			}
		}
		if deadline.IsZero() {
			return nil
		}
		wake := scheduled && next.Before(deadline)
		if wake {
			if !time.Now().Before(next) {
				continue
			}
			deadline = next
		}
		if err := c.SetReadDeadline(deadline); err != nil {
			return err
		}
		n, _, err := c.ReadFrom(in)
		if err != nil {
			if os.IsTimeout(err) {
				if wake {
					continue
				}
				return errors.New("UDP echo timeout")
			}
			return err
		}
		now := time.Now()
		if n != len(out) || !bytes.Equal(in[:24], out[:24]) || !bytes.Equal(in[56:n], out[56:]) {
			return errors.New("unexpected UDP echo payload")
		}
		id := binary.BigEndian.Uint64(in[24:])
		var match *echoRequest
		for i := range pending[:opts.window] {
			if id != 0 && pending[i].seq == id {
				match = &pending[i]
				break
			}
		}
		if match == nil {
			return errors.New("unexpected UDP echo sequence")
		}
		if !w.observe(match.sent.UnixNano(), now.UnixNano(), in[:n]) {
			return errors.New("invalid echo timestamps")
		}
		match.seq = 0
		traffic.Down += uint64(n)
		progress.Add(uint64(n))
	}
}

func (w *echoWindow) observe(start, end int64, p []byte) bool {
	prev := start
	var delta [4]int64
	for i := range delta {
		v := end
		if i < 3 {
			v = int64(binary.BigEndian.Uint64(p[32+8*i:]))
		}
		if v < prev {
			return false
		}
		delta[i] = v - prev
		prev = v
	}
	for i, d := range delta {
		w.sum[i] += d
	}
	w.hist[min((end-start)/100000, int64(len(w.hist)-1))]++
	w.count++
	return true
}

func summarizeEcho(windows []echoWindow) *echoTiming {
	var all echoWindow
	for i := range windows {
		w := &windows[i]
		all.count += w.count
		for j, d := range w.sum {
			all.sum[j] += d
		}
		for j, n := range w.hist {
			all.hist[j] += n
		}
	}
	if all.count == 0 {
		return nil
	}
	avg := func(i int) float64 { return float64(all.sum[i]) / float64(all.count) / 1e3 }
	r := &echoTiming{Samples: all.count, ToMioUS: avg(0), ToTargetUS: avg(1), FromTargetUS: avg(2), FromMioUS: avg(3)}
	r.MeanUS = r.ToMioUS + r.ToTargetUS + r.FromTargetUS + r.FromMioUS
	var total uint64
	for i, n := range all.hist {
		total += uint64(n)
		if total*100 >= all.count*99 {
			if i < len(all.hist)-1 {
				r.P99UpperUS = (i + 1) * 100
			}
			break
		}
	}
	return r
}

func TestEchoTiming(t *testing.T) {
	var windows [2]echoWindow
	var payload [56]byte
	for i, us := range []uint64{10, 40, 60} {
		binary.BigEndian.PutUint64(payload[32+8*i:], us*1000)
	}
	for i := range 100 {
		if !windows[i%2].observe(0, 90000, payload[:]) {
			t.Fatal("valid timing rejected")
		}
	}
	windows[0].observe(0, 1100000, payload[:])
	windows[1].observe(0, 2200000, payload[:])
	binary.BigEndian.PutUint64(payload[40:], 9000)
	if windows[1].observe(0, 90000, payload[:]) {
		t.Fatal("accepted reversed timestamps")
	}
	v := summarizeEcho(windows[:])
	if v.Samples != 102 || v.ToMioUS != 10 || v.ToTargetUS != 30 || v.FromTargetUS != 20 || v.P99UpperUS != 1200 {
		t.Fatal(v)
	}
}

type reorderedEcho struct {
	net.PacketConn
	cancel        context.CancelFunc
	seq           [2]uint64
	writes, reads int
}

func (e *reorderedEcho) SetReadDeadline(time.Time) error  { return nil }
func (e *reorderedEcho) SetWriteDeadline(time.Time) error { return nil }
func (e *reorderedEcho) WriteTo(p []byte, _ net.Addr) (int, error) {
	if e.writes < 2 {
		e.seq[e.writes] = binary.BigEndian.Uint64(p[24:])
	}
	e.writes++
	return len(p), nil
}
func (e *reorderedEcho) ReadFrom(p []byte) (int, net.Addr, error) {
	e.reads++
	binary.BigEndian.PutUint64(p[24:], e.seq[2-e.reads])
	for i := range 3 {
		binary.BigEndian.PutUint64(p[32+8*i:], uint64(time.Now().UnixNano()))
	}
	if e.reads == 2 {
		e.cancel()
	}
	return 1200, nil, nil
}

func TestEchoWindowReordering(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &reorderedEcho{cancel: cancel}
	var w echoWindow
	var traffic usage
	var progress atomic.Uint64
	start := time.Now()
	err := w.exchange(ctx, c, nil, start, start.Add(time.Second), echoOptions{window: 2}, make([]byte, 1200), make([]byte, 1500), &traffic, &progress)
	if !errors.Is(err, context.Canceled) || w.count != 2 || traffic.Down != 2400 || progress.Load() != 2400 || c.writes != 3 {
		t.Fatal(err, w.count, traffic, progress.Load(), c.writes)
	}
}
