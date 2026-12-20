package trojan

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"testing"

	"mio/config"
)

type packetWire struct {
	net.Conn
	data   bytes.Buffer
	writes int
}

func (w *packetWire) Write(p []byte) (int, error) {
	w.writes++
	return w.data.Write(p)
}

func (w *packetWire) Read(p []byte) (int, error) { return w.data.Read(p) }

func TestPacketWrites(t *testing.T) {
	client, err := (Adapter{}).Client(config.Proxy{Password: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"127.0.0.1:53", "[2001:db8::1]:443"} {
		wire := new(packetWire)
		c, err := client.UDP(wire, netip.MustParseAddrPort(addr))
		if err != nil {
			t.Fatal(err)
		}
		wire.data.Reset()
		for _, size := range []int{1200, 8192, 65507, 32} {
			wire.writes = 0
			data := bytes.Repeat([]byte{byte(size + 1)}, size)
			n, err := c.Write(data)
			if err != nil || n != size || wire.writes != 1 {
				t.Fatal(addr, size, n, err, wire.writes)
			}
			got := make([]byte, size)
			if n, err = c.Read(got); err != nil || n != size || !bytes.Equal(got, data) || wire.data.Len() != 0 {
				t.Fatal(addr, size, n, err)
			}
		}
		if n, err := c.Write(make([]byte, 65536)); err != io.ErrShortBuffer || n != 0 || wire.data.Len() != 0 {
			t.Fatal(n, err)
		}
	}
}
