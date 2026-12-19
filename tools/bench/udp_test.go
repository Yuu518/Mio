package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"mio/protocol/testclient"
)

func (s settings) udp(ctx context.Context, p stage, progress *atomic.Uint64) (result, error) {
	return s.echoUDP(ctx, p, progress, echoOptions{})
}

type echoOptions struct {
	window int
	pps    int
	limit  uint64
}

func (s settings) echoUDP(ctx context.Context, p stage, progress *atomic.Uint64, opts echoOptions) (result, error) {
	timed := opts.window > 0
	var r result
	echo, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(s.target()))
	if err != nil {
		return r, err
	}
	prefix := s.hello('p')
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, src, err := echo.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if src.Addr() == s.B && n == 1200 && bytes.HasPrefix(buf[:n], prefix) {
				if timed {
					binary.BigEndian.PutUint64(buf[40:], uint64(time.Now().UnixNano()))
				}
				echo.WriteToUDPAddrPort(buf[:n], src)
			}
		}
	}()
	defer func() { echo.Close(); <-done }()
	if p.Connections < 1 || p.Connections > users {
		return r, errors.New("invalid UDP user count")
	}
	packets := make([]net.PacketConn, p.Connections)
	for i := range packets {
		raw, err := net.DialUDP("udp4", &net.UDPAddr{IP: s.A.AsSlice()}, net.UDPAddrFromAddrPort(s.server()))
		if err != nil {
			return r, err
		}
		defer raw.Close()
		c, err := testclient.Packet(raw, s.target(), "ss128", s.secret("ss128", 0)+":"+s.secret("ss128", i+1), cipherName)
		if err != nil {
			return r, err
		}
		defer c.Close()
		packets[i] = c
	}
	var wg sync.WaitGroup
	var faults [users]error
	var windows []echoWindow
	if timed {
		windows = make([]echoWindow, len(packets))
	}
	start := time.Now()
	for i, c := range packets {
		wg.Go(func() {
			dst := net.UDPAddrFromAddrPort(s.target())
			out, in := make([]byte, 1200), make([]byte, 2048)
			copy(out, prefix)
			out[17] = byte(i + 1)
			if timed {
				first := start
				if opts.pps > 0 {
					first = first.Add(time.Second * time.Duration(i) / time.Duration(opts.pps*p.Connections))
				}
				faults[i] = windows[i].exchange(ctx, c, dst, first, start.Add(p.Duration), opts, out, in, &r.Traffic[i], progress)
				return
			}
			for seq := uint64(1); (opts.limit == 0 || seq <= opts.limit) && time.Since(start) < p.Duration; seq++ {
				if ctx.Err() != nil {
					faults[i] = ctx.Err()
					return
				}
				binary.BigEndian.PutUint64(out[24:], seq)
				sent := time.Now()
				c.SetDeadline(sent.Add(300 * time.Millisecond))
				n, err := c.WriteTo(out, dst)
				if err != nil || n != len(out) {
					faults[i] = errors.Join(io.ErrShortWrite, err)
					return
				}
				r.Traffic[i].Up += 1200
				for {
					n, _, err = c.ReadFrom(in)
					if err != nil {
						var timeout net.Error
						if errors.As(err, &timeout) && timeout.Timeout() {
							break
						}
						faults[i] = err
						return
					}
					if bytes.Equal(in[:n], out) {
						r.Traffic[i].Down += 1200
						progress.Add(1200)
						break
					}
				}
			}
		})
	}
	wg.Wait()
	r.Seconds = time.Since(start).Seconds()
	if timed {
		r.Echo = summarizeEcho(windows)
	}
	r.Gbps = float64(progress.Load()) * 8e-9 / r.Seconds
	for _, v := range r.Traffic {
		r.Sent += v.Up / 1200
		r.Received += v.Down / 1200
		if v.Down > 0 {
			r.Connected++
		}
	}
	if r.Connected != len(packets) {
		return r, errors.Join(errors.New("incomplete UDP echo"), errors.Join(faults[:]...))
	}
	return r, errors.Join(faults[:]...)
}
