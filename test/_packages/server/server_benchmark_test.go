package server

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mio/adapter"
	"mio/common/relay"
	"mio/include"
	"mio/option"
	"mio/protocol/shadowsocks"
	"mio/service/accounting"
	"mio/test/testutil"
)

func benchmarkServer(b *testing.B, blockBitTorrent bool) *Server {
	b.Helper()
	dir := testutil.Dir(b)
	cfg, err := option.Decode([]byte("dns:\n  servers: [udp://127.0.0.1:53]\n  listener: {enabled: true, listen: '127.0.0.1:0'}\n"), dir)
	if err != nil {
		b.Fatal(err)
	}
	cfg.DNS.Listener.Enabled = false
	cfg.Route.BlockBitTorrent = blockBitTorrent
	cfg.State.Path = filepath.Join(dir, "bench.db")
	cfg.State.Checkpoint = time.Hour
	s, err := Start(cfg, include.Lookup)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := s.Close(); err != nil {
			b.Error(err)
		}
	})
	n := &node{name: "xboard:main:0000000000000000000000000000000000000000000000000000000000000000:7:42", protocol: "snell", tcp: true, udp: true, rate: accounting.NewRate(), accepted: new(atomic.Uint64), serve: &adapter.Server{}}
	edit := n.users.Edit()
	for id := int64(1); id <= 4096; id++ {
		edit.Set(id, &user{bandwidth: new(relay.Bandwidth)})
	}
	n.users = edit.Finish()
	p := *s.current.Load()
	p.nodes = map[string]*node{loopback: n}
	s.current.Store(&p)
	return s
}

func BenchmarkFlowChurn(b *testing.B) {
	s := benchmarkServer(b, false)
	var start atomic.Int64
	source := netip.MustParseAddr("192.0.2.10")
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := start.Add(193)
		for pb.Next() {
			f, err := s.begin(s.ctx, loopback, source, i%4096+1, "", nil, "tcp")
			if err != nil {
				b.Error(err)
				return
			}
			f.counter.Upload.Add(1500)
			f.end()
			i++
		}
	})
}

func BenchmarkUDPReply(b *testing.B) {
	benchmarkUDPReply(b, false)
}

func benchmarkUDPReply(b *testing.B, blockBitTorrent bool) {
	s := benchmarkServer(b, blockBitTorrent)
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer dst.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		data := make([]byte, 2048)
		for {
			n, src, err := dst.ReadFromUDPAddrPort(data)
			if err != nil {
				return
			}
			if _, err = dst.WriteToUDPAddrPort(data[:n], src); err != nil {
				return
			}
		}
	}()
	f, err := s.begin(s.ctx, loopback, netip.MustParseAddr("192.0.2.10"), 1, "", nil, "udp")
	if err != nil {
		b.Fatal(err)
	}
	a := newAssociation(f, nil)
	defer a.Close()
	data := make([]byte, 1200)
	target := dst.LocalAddr().String()
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		if _, err := a.WriteTo(data, target); err != nil {
			b.Fatal(err)
		}
		if n, _, err := a.ReadFrom(data); err != nil || n != len(data) {
			b.Fatal(n, err)
		}
	}
	b.StopTimer()
	dst.Close()
	<-done
	if a.counter.Upload.Load() != uint64(b.N)*1200 || a.counter.Download.Load() != uint64(b.N)*1200 {
		b.Fatal("traffic mismatch")
	}
}

func BenchmarkShadowsocksFirstReply(b *testing.B) {
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(previous)
	for _, method := range []string{"aes-128-gcm", "2022-blake3-aes-128-gcm"} {
		b.Run(method, func(b *testing.B) {
			const password = "AQEBAQEBAQEBAQEBAQEBAQ=="
			cfg, err := option.Decode([]byte("log: {level: off}\ninbounds:\n  - name: test\n    type: shadowsocks\n    listen: 127.0.0.1\n    port: 0\n    network: [tcp]\n    cipher: "+method+"\n    password: "+password+"\n"), testutil.Dir(b))
			check(b, err)
			s, err := Start(cfg, include.Lookup)
			check(b, err)
			defer s.Close()
			client, err := (shadowsocks.Adapter{}).Client(option.Proxy{Method: method, Password: password})
			check(b, err)
			dst := echo(b)
			proxy := s.listeners[loopback].Addr().String()
			var request, reply [32]byte
			request[0] = 1
			for _, mode := range []string{"early", "separate"} {
				b.Run(mode, func(b *testing.B) {
					open := client.TCP
					if mode == "early" {
						open = client.EarlyTCP
					}
					b.ReportAllocs()
					for b.Loop() {
						raw, err := net.DialTimeout("tcp", proxy, time.Second)
						check(b, err)
						check(b, raw.SetDeadline(time.Now().Add(5*time.Second)))
						c, err := open(raw, dst)
						check(b, err)
						_, err = c.Write(request[:])
						check(b, err)
						_, err = io.ReadFull(c, reply[:])
						check(b, err)
						c.Close()
						if reply != request {
							b.Fatal("incorrect first reply")
						}
					}
				})
			}
		})
	}
}

func BenchmarkSnellRelay(b *testing.B) {
	b.Run("upload", func(b *testing.B) { benchmarkSnellDirection(b, 256<<10, 1, false) })
	b.Run("download", func(b *testing.B) { benchmarkSnellDirection(b, 1, 256<<10, false) })
}

func BenchmarkBlockBitTorrent(b *testing.B) {
	b.Run("udp", func(b *testing.B) { benchmarkUDPReply(b, true) })
	b.Run("upload", func(b *testing.B) { benchmarkSnellDirection(b, 256<<10, 1, true) })
	b.Run("download", func(b *testing.B) { benchmarkSnellDirection(b, 1, 256<<10, true) })
}

func benchmarkSnellDirection(b *testing.B, upload, download int, blockBitTorrent bool) {
	cfg, _ := fixture(b, "snell6")
	cfg.Route.BlockBitTorrent = blockBitTorrent
	cfg.Timeouts.Handshake = 10 * time.Second
	s, err := Start(cfg, include.Lookup)
	check(b, err)
	defer s.Close()
	target, err := net.Listen("tcp", loopback)
	check(b, err)
	var workers sync.WaitGroup
	defer func() { target.Close(); workers.Wait() }()
	block := max(upload, download)
	workers.Go(func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			workers.Go(func() {
				defer conn.Close()
				buf := make([]byte, block)
				for {
					if _, err := io.ReadFull(conn, buf[:upload]); err != nil {
						return
					}
					if _, err := conn.Write(buf[:download]); err != nil {
						return
					}
				}
			})
		}
	})
	var clients [16]net.Conn
	for i := range clients {
		c := connectTest(b, s, "snell6", nil, target.Addr().(*net.TCPAddr).AddrPort())
		defer c.Close()
		check(b, c.SetDeadline(time.Now().Add(time.Minute)))
		clients[i] = c
	}
	var send sync.WaitGroup
	b.ReportAllocs()
	b.SetBytes(int64(block))
	b.ResetTimer()
	for i, c := range clients {
		send.Go(func() {
			buf := make([]byte, block)
			for j := i; j < b.N; j += len(clients) {
				if n, err := c.Write(buf[:upload]); err != nil || n != upload {
					b.Error(n, err)
					return
				}
				if _, err := io.ReadFull(c, buf[:download]); err != nil {
					b.Error(err)
					return
				}
			}
		})
	}
	send.Wait()
	b.StopTimer()
	for _, c := range clients {
		c.Close()
	}
	check(b, s.Close())
	db, err := accounting.Open(cfg.State.Path, time.Hour, nil)
	check(b, err)
	defer db.Close()
	up, down, err := db.Usage("test", cfg.Inbounds[0].Users[0].ID)
	if err != nil || up != uint64(b.N)*uint64(upload) || down != uint64(b.N)*uint64(download) {
		b.Fatal(up, down, err)
	}
}
