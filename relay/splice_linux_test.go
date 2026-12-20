package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"mio/accounting"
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
			done <- b.Transfer(ctx, local, remote, &count, &bw, time.Minute, time.Second, 0, &totals)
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
