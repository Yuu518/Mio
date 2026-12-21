package bittorrent_test

import (
	"io"
	"net"
	"os"
	"testing"
	"time"

	"mio/bittorrent"
	"mio/protocol"
)

type frame struct {
	data     []byte
	released int
}

func (f *frame) Bytes() []byte { return f.data }
func (f *frame) Release()      { f.released++ }

type chunkConn struct {
	net.Conn
	frames []*frame
}

func (c *chunkConn) ReadChunk() (protocol.Buffer, error) {
	if len(c.frames) == 0 {
		return nil, io.EOF
	}
	f := c.frames[0]
	c.frames = c.frames[1:]
	return f, nil
}

type recordConn struct{ *chunkConn }

func (c *recordConn) PreferLargeBuffer() bool { return true }

func (c *recordConn) PrepareWrite(b []byte) ([]byte, func([]byte) (int, error)) {
	return b[1:], c.Write
}

func TestGuardedRecordWriter(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	c := &recordConn{&chunkConn{Conn: left, frames: []*frame{{data: []byte("\x13BitTorrent protocol")}}}}
	guard := bittorrent.GuardReads(c)
	data, _ := guard.(protocol.StreamWriter).PrepareWrite(make([]byte, 1024))
	if len(data) != 1023 || !guard.(interface{ PreferLargeBuffer() bool }).PreferLargeBuffer() {
		t.Fatal("missing record writer capabilities")
	}
	if _, ok := guard.(protocol.BufferedStreamWriter); ok {
		t.Fatal("unexpected buffer allocator")
	}
	if b, err := guard.(protocol.StreamReader).ReadChunk(); b != nil || err == nil {
		t.Fatal("accepted BitTorrent handshake")
	}
}

func TestGuardedChunks(t *testing.T) {
	for _, suffix := range []string{"Torrent protocol", "coin", ""} {
		left, right := net.Pipe()
		first := &frame{data: []byte("\x13Bit")}
		last := &frame{data: []byte(suffix)}
		c := &chunkConn{Conn: left, frames: []*frame{first}}
		if suffix != "" {
			c.frames = append(c.frames, last)
		}
		r := bittorrent.GuardReads(c).(protocol.StreamReader)
		b, err := r.ReadChunk()
		left.Close()
		right.Close()
		if suffix == "Torrent protocol" {
			if err == nil || b != nil {
				t.Fatal("accepted fragmented handshake")
			}
		} else {
			if b == nil || string(b.Bytes()) != "\x13Bit"+suffix || suffix == "" && err != io.EOF || suffix != "" && err != nil {
				t.Fatal(suffix, err)
			}
			b.Release()
		}
		if first.released != 1 || suffix != "" && last.released != 1 {
			t.Fatal(first.released, last.released)
		}
	}
	first := &frame{data: make([]byte, 65535)}
	c := &chunkConn{frames: []*frame{first}}
	b, err := bittorrent.GuardReads(c).(protocol.StreamReader).ReadChunk()
	if err != nil || b != first || first.released != 0 {
		t.Fatal("unexpected frame copy or release")
	}
	b.Release()
}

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
