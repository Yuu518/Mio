package naive

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

type frameWriter struct {
	net.Conn
	wire bytes.Buffer
}

func (c *frameWriter) Write(b []byte) (int, error) { return c.wire.Write(b) }

func TestPaddingBoundary(t *testing.T) {
	dst := new(frameWriter)
	c := padded{Conn: dst}
	data := bytes.Repeat([]byte{0x5a}, 65536)
	for range 7 {
		if n, err := c.Write(data[:1024]); err != nil || n != 1024 {
			t.Fatal(n, err)
		}
	}
	if n, err := c.Write(data); err != nil || n != len(data) {
		t.Fatal(n, err)
	}
	for i := range 8 {
		var header [3]byte
		if _, err := io.ReadFull(&dst.wire, header[:]); err != nil {
			t.Fatal(err)
		}
		want := 1024
		if i == 7 {
			want = 65535
		}
		if int(binary.BigEndian.Uint16(header[:])) != want || !bytes.Equal(dst.wire.Next(want), data[:want]) {
			t.Fatal("unexpected payload", i)
		}
		padding := int(header[2])
		if !bytes.Equal(dst.wire.Next(padding), make([]byte, padding)) {
			t.Fatal("unexpected padding", i)
		}
	}
	if !bytes.Equal(dst.wire.Bytes(), data[65535:]) {
		t.Fatal("unexpected data after padding")
	}
}
