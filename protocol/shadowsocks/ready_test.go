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

	"mio/config"
	"mio/protocol"
)

type gatedWire struct {
	handshakeWire
	reads int
	tail  []byte
}

func (w *gatedWire) Read(p []byte) (int, error) {
	w.reads++
	if w.data.Len() == 0 && w.tail == nil {
		return 0, errors.New("unexpected underlying read")
	}
	return w.data.Read(p)
}

func TestStream2022TryReadChunkHalfFrame(t *testing.T) {
	const method = "2022-blake3-aes-256-gcm"
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	client, err := (Adapter{}).Client(config.Proxy{Method: method, Password: key})
	if err != nil {
		t.Fatal(err)
	}
	w := new(handshakeWire)
	c, err := client.TCP(w, netip.MustParseAddrPort("127.0.0.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	want := [3][]byte{
		bytes.Repeat([]byte{1}, 64),
		bytes.Repeat([]byte{2}, 256),
		bytes.Repeat([]byte{3}, 96),
	}
	var ends [3]int
	for i, p := range want {
		if _, err = c.Write(p); err != nil {
			t.Fatal(err)
		}
		ends[i] = w.data.Len()
	}
	raw := bytes.Clone(w.data.Bytes())
	cut := ends[0] + 18 + 80
	input := &gatedWire{}
	input.data.Write(raw[:cut])

	s, err := newService2022(32, "", []int64{1}, []string{key}, protocol.Handle{Stream: func(_ context.Context, _ int64, conn net.Conn, _ protocol.Destination) error {
		stream := conn.(protocol.BufferedStreamReader)
		b, err := stream.TryReadChunk()
		if err != nil || b == nil {
			return errors.New("first frame not ready")
		}
		got0 := bytes.Equal(b.Bytes(), want[0])
		b.Release()
		if !got0 {
			return errors.New("first frame mismatch")
		}

		before := input.reads
		for range 2 {
			b, err = stream.TryReadChunk()
			if err != nil || b != nil {
				return errors.New("half frame unexpectedly returned")
			}
			if input.reads != before {
				return errors.New("TryReadChunk touched underlying conn")
			}
		}

		input.tail = raw[cut:]
		input.data.Write(input.tail)
		for i := 1; i < len(want); i++ {
			b, err = stream.ReadChunk()
			if err != nil {
				return err
			}
			ok := bytes.Equal(b.Bytes(), want[i])
			b.Release()
			if !ok {
				return errors.New("subsequent frame mismatch")
			}
		}
		if _, err = stream.ReadChunk(); err != io.EOF {
			return errors.New("expected EOF")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.retire()
	if err = s.stream(t.Context(), input); err != nil {
		t.Fatal(err)
	}
}
