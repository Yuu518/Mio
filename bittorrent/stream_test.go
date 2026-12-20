package bittorrent_test

import (
	"io"
	"net"
	"os"
	"testing"
	"time"

	"mio/bittorrent"
)

func TestSlowHandshake(t *testing.T) {
	for _, side := range []string{"read", "write"} {
		t.Run(side, func(t *testing.T) {
			t.Parallel()
			reader, writer := net.Pipe()
			if side == "read" {
				reader = bittorrent.GuardReads(reader)
			} else {
				writer = bittorrent.GuardWrites(writer)
			}
			defer reader.Close()
			defer writer.Close()
			done := make(chan error, 1)
			resume := make(chan struct{})
			go func() {
				if _, err := io.WriteString(writer, "\x13Bit"); err != nil {
					done <- err
					return
				}
				<-resume
				_, err := io.WriteString(writer, "Torrent protocol")
				writer.Close()
				done <- err
			}()
			timer := time.AfterFunc(3*time.Second, func() { reader.Close() })
			defer timer.Stop()
			var buf [64]byte
			n, err := reader.Read(buf[:])
			close(resume)
			if err != nil || string(buf[:n]) != "\x13Bit" {
				t.Fatalf("prefix %q: %v", buf[:n], err)
			}
			n, err = reader.Read(buf[:])
			if n != 0 || err == nil || os.IsTimeout(err) {
				t.Fatalf("handshake suffix %q: %v", buf[:n], err)
			}
			if err = <-done; (err != nil) != (side == "write") {
				t.Fatalf("unexpected write result: %v", err)
			}
		})
	}
}
