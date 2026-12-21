package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"mio/service/accounting"
)

func TestTCPTransferRateChange(t *testing.T) {
	for _, extra := range []int64{0, 4 * Bulk} {
		b, err := NewBuffers(1, 2*Small+extra, 0)
		if err != nil {
			t.Fatal(err)
		}
		client, local := pair(t)
		remote, server := pair(t)
		client.SetDeadline(time.Now().Add(5 * time.Second))
		server.SetDeadline(time.Now().Add(5 * time.Second))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var bw Bandwidth
		var count accounting.Counter
		var totals Totals
		done := make(chan error, 1)
		go func() {
			done <- b.Transfer(ctx, local, remote, &count, &bw, time.Minute, time.Second, 0, false, &totals)
		}()
		data := bytes.Repeat([]byte("0123456789abcdef"), Bulk/4)
		got := make([]byte, len(data))
		for _, ends := range [][2]net.Conn{{client, server}, {server, client}} {
			wrote := make(chan error, 1)
			go func() {
				_, err := ends[0].Write(data)
				wrote <- err
			}()
			if _, err := io.ReadFull(ends[1], got); err != nil || !bytes.Equal(got, data) {
				t.Fatal("incorrect stream", err)
			}
			if err := <-wrote; err != nil {
				t.Fatal(err)
			}
			clear(got)
		}
		bw.Update(0, 1)
		if _, err := server.Write(data[:Bulk]); err != nil {
			t.Fatal(err)
		}
		client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, err := io.ReadFull(client, got[:Large+1])
		if e, ok := err.(net.Error); !ok || !e.Timeout() || n > Large {
			t.Fatal("rate change ignored", n, err)
		}
		cancel()
		select {
		case err := <-done:
			if err != context.Canceled {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("cancellation blocked")
		}
		if totals.Upload != uint64(len(data)) || totals.Download != uint64(len(data)+n) ||
			count.Upload.Load() != totals.Upload || count.Download.Load() != totals.Download || b.spare.Load() != extra {
			t.Fatal(totals, n, b.spare.Load())
		}
	}
}

func TestBitTorrentSplice(t *testing.T) {
	b, err := NewBuffers(1, 2*Small+4*Bulk, 0)
	if err != nil {
		t.Fatal(err)
	}
	client, local := pair(t)
	remote, server := pair(t)
	client.SetDeadline(time.Now().Add(5 * time.Second))
	server.SetDeadline(time.Now().Add(5 * time.Second))
	original := spliceTCP
	defer func() { spliceTCP = original }()
	var attempts, handled atomic.Int32
	spliceTCP = func(ctx context.Context, src, dst *net.TCPConn, d direction) (bool, error) {
		attempts.Add(1)
		ok, err := original(ctx, src, dst, d)
		if ok {
			handled.Add(1)
		}
		return ok, err
	}
	var count accounting.Counter
	var total Totals
	done := make(chan error, 1)
	go func() {
		done <- b.Transfer(t.Context(), local, remote, &count, &Bandwidth{}, time.Minute, 3*time.Second, 0, true, &total)
	}()
	data := bytes.Repeat([]byte("ordinary traffic"), Bulk/4)
	for _, ends := range [][2]net.Conn{{client, server}, {server, client}} {
		written := make(chan error, 1)
		go func() {
			_, err := ends[0].Write(data)
			if err == nil {
				err = ends[0].(*net.TCPConn).CloseWrite()
			}
			written <- err
		}()
		got, err := io.ReadAll(ends[1])
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal("corrupt stream", err, len(got))
		}
		if err = <-written; err != nil {
			t.Fatal(err)
		}
	}
	if err = <-done; err != nil || attempts.Load() != 2 || total.Upload != uint64(len(data)) || total.Download != total.Upload {
		t.Fatal(err, attempts.Load(), total)
	}
	t.Logf("splice handled %d of %d directions", handled.Load(), attempts.Load())
}
