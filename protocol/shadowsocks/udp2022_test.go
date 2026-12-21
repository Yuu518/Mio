package shadowsocks

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/database64128/shadowsocks-go/conn"

	"mio/config"
	"mio/protocol"
)

func TestUDP2022PacketPoolBoundariesAndOverwrite(t *testing.T) {
	cases := []struct {
		len  int
		want int
	}{
		{0, smallPacketSize},
		{1, smallPacketSize},
		{255, smallPacketSize},
		{256, smallPacketSize},
		{257, mtuPacketSize},
		{1200, mtuPacketSize},
		{1472, mtuPacketSize},
		{1536, mtuPacketSize},
		{1537, mediumPacketSize},
		{4096, mediumPacketSize},
		{4097, largePacketSize},
		{16384, largePacketSize},
		{16385, maxPacketSize},
		{65507, maxPacketSize},
		{65536, maxPacketSize},
		{65537, 65537},
	}
	dst := conn.AddrFromIPPort(netip.MustParseAddrPort("192.0.2.9:443"))
	shared := make([]byte, 70000)
	for i, tc := range cases {
		q := &channel2022{inbox: newInbox()}
		fill := byte(i + 17)
		for j := range tc.len {
			shared[j] = fill ^ byte(j)
		}
		q.enqueue(shared[:tc.len], dst)
		for j := range tc.len + 16 {
			shared[j] = 0xff
		}
		if got := q.queued.Load(); got != int64(tc.want) {
			t.Fatalf("len=%d queued=%d want=%d", tc.len, got, tc.want)
		}
		b, addr, err := q.ReadDatagram()
		if err != nil {
			t.Fatalf("len=%d read err=%v", tc.len, err)
		}
		if q.queued.Load() != 0 {
			t.Fatalf("len=%d queued after read=%d", tc.len, q.queued.Load())
		}
		if addr != "192.0.2.9:443" || len(b.Bytes()) != tc.len {
			t.Fatalf("len=%d addr=%s gotLen=%d", tc.len, addr, len(b.Bytes()))
		}
		if pb, ok := b.(packetBuffer); !ok || pb.RawCap() != tc.want {
			t.Fatalf("len=%d rawCap mismatch", tc.len)
		}
		for j, v := range b.Bytes() {
			if v != (fill ^ byte(j)) {
				t.Fatalf("len=%d overwritten or corrupted at %d: got %x", tc.len, j, v)
			}
		}
		b.Release()
	}
}

func TestUDP2022FrameReuseDifferentLengths(t *testing.T) {
	q := &channel2022{inbox: newInbox()}
	firstDst := conn.AddrFromIPPort(netip.MustParseAddrPort("192.0.2.1:53"))
	secondDst := conn.AddrFromIPPort(netip.MustParseAddrPort("192.0.2.2:853"))
	lengths := []int{1536, 300, 1200, 257, 1500, 256, 0, 128, 256, 4096, 1600}
	scratch := make([]byte, 4096)
	var seenMTU *frame2022
	var seenSmall *frame2022
	for step, n := range lengths {
		tag := byte(0x20 + step)
		for i := range n {
			scratch[i] = tag + byte(i%13)
		}
		dst := firstDst
		if step%2 == 1 {
			dst = secondDst
		}
		q.enqueue(scratch[:n], dst)
		clear(scratch[:n])
		b, addr, err := q.ReadDatagram()
		if err != nil {
			t.Fatal(step, err)
		}
		if addr != dst.String() || len(b.Bytes()) != n {
			t.Fatalf("step %d addr=%s len=%d want=%d", step, addr, len(b.Bytes()), n)
		}
		for i, v := range b.Bytes() {
			if v != tag+byte(i%13) {
				t.Fatalf("step %d stale byte at %d: got %x", step, i, v)
			}
		}
		f := b.(*frame2022)
		switch {
		case n <= smallPacketSize:
			if f.RawCap() != smallPacketSize {
				t.Fatalf("step %d small cap=%d", step, f.RawCap())
			}
			if seenSmall == nil {
				seenSmall = f
			}
		case n <= mtuPacketSize:
			if f.RawCap() != mtuPacketSize {
				t.Fatalf("step %d mtu cap=%d", step, f.RawCap())
			}
			if seenMTU == nil {
				seenMTU = f
			}
		}
		b.Release()
	}
	if seenMTU == nil || seenSmall == nil || q.queued.Load() != 0 {
		t.Fatal("missing tier exercise or leaked budget", q.queued.Load())
	}
}

func TestUDP2022CapacityBudgetAndReclaim(t *testing.T) {
	dst := conn.AddrFromIPPort(netip.MustParseAddrPort("127.0.0.1:53"))

	t.Run("mixed_budget_ceiling_and_short_read", func(t *testing.T) {
		q := &channel2022{inbox: newInbox()}
		for range 3 {
			q.enqueue(make([]byte, 20000), dst)
		}
		for range 42 {
			q.enqueue(make([]byte, 1200), dst)
		}
		for range 4 {
			q.enqueue(make([]byte, 10), dst)
		}
		if q.queued.Load() != 256<<10 || len(q.packets) != 49 {
			t.Fatalf("queued=%d count=%d", q.queued.Load(), len(q.packets))
		}
		q.enqueue(nil, dst)
		if q.queued.Load() != 256<<10 || len(q.packets) != 49 {
			t.Fatal("accepted packet past 256KiB capacity budget")
		}
		if _, _, err := q.ReadFrom(make([]byte, 16)); !errors.Is(err, io.ErrShortBuffer) {
			t.Fatal("expected short buffer error, got", err)
		}
		if q.queued.Load() != (256<<10)-maxPacketSize {
			t.Fatalf("short read did not reclaim full 64KiB buffer capacity: %d", q.queued.Load())
		}
		q.enqueue(make([]byte, 16385), dst)
		if q.queued.Load() != 256<<10 {
			t.Fatalf("expected full budget after replacement, got %d", q.queued.Load())
		}
		close(q.packets)
		q.drain()
		if q.queued.Load() != 0 {
			t.Fatalf("queued after drain: %d", q.queued.Load())
		}
	})

	t.Run("mtu_channel_slot_limit", func(t *testing.T) {
		q := &channel2022{inbox: newInbox()}
		payload := make([]byte, 1200)
		for range 128 {
			q.enqueue(payload, dst)
		}
		if len(q.packets) != 128 || q.queued.Load() != 128*mtuPacketSize {
			t.Fatalf("unexpected mtu burst state: len=%d queued=%d", len(q.packets), q.queued.Load())
		}
		q.enqueue(payload, dst)
		if len(q.packets) != 128 || q.queued.Load() != 128*mtuPacketSize {
			t.Fatal("exceeded 128-packet channel limit")
		}
		close(q.packets)
		q.drain()
		if q.queued.Load() != 0 {
			t.Fatalf("queued after drain: %d", q.queued.Load())
		}
	})
}

func TestUDP2022AdmissionFailureAndMigrationDrain(t *testing.T) {
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 16)) }
	const method = "2022-blake3-aes-128-gcm"
	client, err := (Adapter{}).Client(config.Proxy{Method: method, Password: key(1) + ":" + key(2)})
	if err != nil {
		t.Fatal(err)
	}
	wire := new(packetWire)
	dst := netip.MustParseAddrPort("127.0.0.1:8080")
	c, err := client.UDP(wire, dst)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("handler_error_reclaims_queued", func(t *testing.T) {
		done := make(chan *channel2022, 1)
		var s *service2022
		handle := protocol.Handle{Packet: func(_ context.Context, _ int64, _ netip.Addr, local protocol.Datagrams) error {
			done <- local.(*channel2022)
			return errors.New("admission denied")
		}}
		s, err = newService2022(16, key(1), []int64{7}, []string{key(2)}, handle)
		if err != nil {
			t.Fatal(err)
		}
		defer s.retire()
		deliver := s.packet(t.Context(), replyWire{wire: wire})
		if _, err := c.Write(bytes.Repeat([]byte{9}, 1200)); err != nil {
			t.Fatal(err)
		}
		if err := deliver(netip.MustParseAddrPort("192.0.2.10:1111"), bytes.Clone(wire.data)); err != nil {
			t.Fatal(err)
		}
		var ch *channel2022
		select {
		case ch = <-done:
		case <-time.After(time.Second):
			t.Fatal("handler did not run")
		}
		deadline := time.Now().Add(time.Second)
		for ch.queued.Load() != 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if ch.queued.Load() != 0 {
			t.Fatalf("unreclaimed queued bytes on handler failure: %d", ch.queued.Load())
		}
	})

	t.Run("source_migration_and_cancel_drain", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		channels := make(chan *channel2022, 2)
		release := make(chan struct{})
		handle := protocol.Handle{Packet: func(ctx context.Context, _ int64, _ netip.Addr, local protocol.Datagrams) error {
			channels <- local.(*channel2022)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil
		}}
		s, err := newService2022(16, key(1), []int64{7}, []string{key(2)}, handle)
		if err != nil {
			t.Fatal(err)
		}
		defer s.retire()
		deliver := s.packet(ctx, replyWire{wire: wire})
		sendFrom := func(src string, fill byte) {
			if _, err := c.Write(bytes.Repeat([]byte{fill}, 1200)); err != nil {
				t.Fatal(err)
			}
			buf := bytes.Clone(wire.data)
			if err := deliver(netip.MustParseAddrPort(src), buf); err != nil {
				t.Fatal(err)
			}
			clear(buf)
		}
		sendFrom("192.0.2.10:2001", 1)
		sendFrom("192.0.2.10:2001", 2)
		first := <-channels
		sendFrom("192.0.2.10:2002", 3)
		second := <-channels
		close(release)
		cancel()
		deadline := time.Now().Add(time.Second)
		for (first.queued.Load() != 0 || second.queued.Load() != 0) && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if first.queued.Load() != 0 || second.queued.Load() != 0 {
			t.Fatalf("leaked queued budget: first=%d second=%d", first.queued.Load(), second.queued.Load())
		}
	})
}

func TestUDP2022SteadyStateZeroAllocs(t *testing.T) {
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 16)) }
	const method = "2022-blake3-aes-128-gcm"
	client, err := (Adapter{}).Client(config.Proxy{Method: method, Password: key(1) + ":" + key(2)})
	if err != nil {
		t.Fatal(err)
	}
	wire := new(packetWire)
	dst := netip.MustParseAddrPort("127.0.0.1:10000")
	c, err := client.UDP(wire, dst)
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddrPort("192.0.2.5:9000")
	ready := make(chan *channel2022, 1)
	done := make(chan struct{})
	defer close(done)
	s, err := newService2022(16, key(1), []int64{7}, []string{key(2)}, protocol.Handle{
		Packet: func(_ context.Context, _ int64, _ netip.Addr, local protocol.Datagrams) error {
			ready <- local.(*channel2022)
			<-done
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.retire()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	clientSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientSock.Close()
	src = clientSock.LocalAddr().(*net.UDPAddr).AddrPort()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		var sink [2048]byte
		for {
			if _, _, err := clientSock.ReadFromUDPAddrPort(sink[:]); err != nil {
				return
			}
		}
	}()
	defer func() {
		clientSock.Close()
		<-drained
	}()
	deliver := s.packet(t.Context(), pc)

	const total = 66
	rawPackets := make([][]byte, total)
	payload := bytes.Repeat([]byte{0x42}, 1200)
	for i := range rawPackets {
		if _, err := c.Write(payload); err != nil {
			t.Fatal(err)
		}
		rawPackets[i] = bytes.Clone(wire.data)
	}

	scratch := make([]byte, 2048)
	copy(scratch, rawPackets[0])
	if err := deliver(src, scratch[:len(rawPackets[0])]); err != nil {
		t.Fatal(err)
	}
	ch := <-ready
	b, addr, err := ch.ReadDatagram()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.WriteTo(b.Bytes(), addr); err != nil {
		t.Fatal(err)
	}
	b.Release()

	idx := 1
	allocs := testing.AllocsPerRun(total-2, func() {
		pkt := rawPackets[idx]
		idx++
		n := copy(scratch, pkt)
		if err := deliver(src, scratch[:n]); err != nil {
			t.Fatal(err)
		}
		clear(scratch[:n])
		d, target, err := ch.ReadDatagram()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ch.WriteTo(d.Bytes(), target); err != nil {
			t.Fatal(err)
		}
		d.Release()
	})
	if allocs != 0 {
		t.Fatalf("expected 0 steady-state allocations per 1200B SS2022 UDP echo, got %.2f", allocs)
	}
}

func BenchmarkUDP2022Echo1200(b *testing.B) {
	key := func(v byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{v}, 16)) }
	const method = "2022-blake3-aes-128-gcm"
	client, err := (Adapter{}).Client(config.Proxy{Method: method, Password: key(1) + ":" + key(2)})
	if err != nil {
		b.Fatal(err)
	}
	wire := new(packetWire)
	dst := netip.MustParseAddrPort("127.0.0.1:10000")
	c, err := client.UDP(wire, dst)
	if err != nil {
		b.Fatal(err)
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer pc.Close()
	clientSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	src := clientSock.LocalAddr().(*net.UDPAddr).AddrPort()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		var sink [2048]byte
		for {
			if _, _, err := clientSock.ReadFromUDPAddrPort(sink[:]); err != nil {
				return
			}
		}
	}()
	defer func() {
		clientSock.Close()
		<-drained
	}()

	ready := make(chan *channel2022, 1)
	done := make(chan struct{})
	defer close(done)
	s, err := newService2022(16, key(1), []int64{7}, []string{key(2)}, protocol.Handle{
		Packet: func(_ context.Context, _ int64, _ netip.Addr, local protocol.Datagrams) error {
			ready <- local.(*channel2022)
			<-done
			return nil
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer s.retire()
	deliver := s.packet(b.Context(), pc)
	payload := bytes.Repeat([]byte{0x5a}, 1200)

	rawPackets := make([][]byte, b.N+1)
	for i := range rawPackets {
		if _, err := c.Write(payload); err != nil {
			b.Fatal(err)
		}
		rawPackets[i] = bytes.Clone(wire.data)
	}
	scratch := make([]byte, 2048)
	n := copy(scratch, rawPackets[0])
	if err := deliver(src, scratch[:n]); err != nil {
		b.Fatal(err)
	}
	ch := <-ready
	d, target, err := ch.ReadDatagram()
	if err != nil {
		b.Fatal(err)
	}
	if _, err := ch.WriteTo(d.Bytes(), target); err != nil {
		b.Fatal(err)
	}
	d.Release()

	b.ReportAllocs()
	b.SetBytes(1200)
	b.ResetTimer()
	for i := 1; i <= b.N; i++ {
		n := copy(scratch, rawPackets[i])
		if err := deliver(src, scratch[:n]); err != nil {
			b.Fatal(err)
		}
		d, target, err := ch.ReadDatagram()
		if err != nil {
			b.Fatal(err)
		}
		if _, err := ch.WriteTo(d.Bytes(), target); err != nil {
			b.Fatal(err)
		}
		d.Release()
	}
}
