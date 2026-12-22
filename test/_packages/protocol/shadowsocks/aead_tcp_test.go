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

	"mio/adapter"
	"mio/option"
)

type streamWire struct {
	handshakeWire
	writes int
}

func (w *streamWire) Write(p []byte) (int, error) {
	w.writes++
	return w.data.Write(p)
}

func TestFirstFrames(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"} {
		t.Run(method, func(t *testing.T) {
			_, size := adapter.SS2022Method(method)
			key := func(n byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, max(16, size))) }
			cred := adapter.Credentials{Users: map[int64]adapter.Credential{7: {Key: key(1)}, 8: {Key: key(2)}}}
			password := key(2)
			frame := 16383
			if size > 0 {
				frame = 65535
				cred.ServerKey = key(3)
				password = cred.ServerKey + ":" + password
			}
			dst := netip.MustParseAddrPort("[2001:db8::1]:443")
			initial := bytes.Repeat([]byte{1}, 1200)
			reply := bytes.Repeat([]byte{2}, 2*frame)
			w := new(streamWire)
			client, err := (Adapter{}).Client(option.Proxy{Method: method, Password: password})
			if err != nil {
				t.Fatal(err)
			}
			c, err := client.EarlyTCP(w, dst)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if w.writes != 0 {
				t.Fatal("premature request")
			}
			if n, err := c.Write(initial); err != nil || n != len(initial) || w.writes != 1 {
				t.Fatal(n, err, w.writes)
			}
			request := bytes.Clone(w.data.Bytes())
			accepted := 0
			s, err := (Adapter{}).New(option.Inbound{Method: method}, cred, adapter.Handle{Stream: func(_ context.Context, id int64, conn net.Conn, target adapter.Destination) error {
				accepted++
				if id != 8 || target.IP != dst.Addr() || target.Port != dst.Port() || !conn.(interface{ HasInitialPayload() bool }).HasInitialPayload() {
					return errors.New("incorrect initial request")
				}
				data := make([]byte, len(initial))
				if _, err := io.ReadFull(conn, data); err != nil || !bytes.Equal(data, initial) {
					return errors.New("incorrect initial payload")
				}
				if conn.(interface{ HasInitialPayload() bool }).HasInitialPayload() {
					return errors.New("initial payload still pending")
				}
				_, err := conn.Write(reply)
				return err
			}})
			if err != nil {
				t.Fatal(err)
			}
			if s.Retire != nil {
				defer s.Retire()
			}
			if err = s.TCP(t.Context(), w); err != nil || w.writes != 3 {
				t.Fatal(err, w.writes)
			}
			data := make([]byte, len(reply))
			for i := 0; i < len(data); i += frame {
				if n, err := c.Read(data[i:]); err != nil || n != frame {
					t.Fatal(n, err)
				}
			}
			if !bytes.Equal(data, reply) {
				t.Fatal("incorrect response")
			}
			if size == 0 {
				for _, pos := range []int{0, len(request) - 1} {
					raw := new(handshakeWire)
					bad := bytes.Clone(request)
					bad[pos] ^= 1
					raw.data.Write(bad)
					if err = s.TCP(t.Context(), raw); err == nil || accepted != 1 {
						t.Fatal("invalid request accepted")
					}
				}
			}
		})
	}
}

func TestPartialInitialFrame(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm"} {
		t.Run(method, func(t *testing.T) {
			const key = "AQEBAQEBAQEBAQEBAQEBAQ=="
			client, err := (Adapter{}).Client(option.Proxy{Method: method, Password: key})
			if err != nil {
				t.Fatal(err)
			}
			w := new(streamWire)
			c, err := client.EarlyTCP(w, netip.MustParseAddrPort("127.0.0.1:443"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			frames := [][]byte{[]byte("initial"), bytes.Repeat([]byte{42}, 16383), []byte("last")}
			for _, data := range frames {
				if n, err := c.Write(data); err != nil || n != len(data) {
					t.Fatal(n, err)
				}
			}
			cred := adapter.Credentials{Users: map[int64]adapter.Credential{7: {Key: key}}}
			h := adapter.Handle{Stream: func(_ context.Context, id int64, conn net.Conn, _ adapter.Destination) error {
				src := conn.(adapter.FramedConn)
				if id != 7 || !bytes.Equal(src.InitialPayload(), frames[0]) {
					return errors.New("incorrect initial frame")
				}
				src.DiscardInitialPayload(3)
				for _, want := range [][]byte{frames[0][3:], frames[1], frames[2]} {
					b, err := src.ReadChunk()
					if err != nil {
						return err
					}
					ok := bytes.Equal(b.Bytes(), want)
					b.Release()
					if !ok || len(src.InitialPayload()) != 0 {
						return errors.New("incorrect remaining frame")
					}
				}
				return nil
			}}
			s, err := (Adapter{}).New(option.Inbound{Method: method, Users: []option.User{{ID: 7}}}, cred, h)
			if err != nil {
				t.Fatal(err)
			}
			if s.Retire != nil {
				defer s.Retire()
			}
			if err = s.TCP(t.Context(), splitConn{w}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEarlyClose(t *testing.T) {
	client, err := (Adapter{}).Client(option.Proxy{Method: "aes-128-gcm", Password: "test"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.EarlyTCP(new(handshakeWire), netip.MustParseAddrPort("127.0.0.1:80"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); done <- err }()
	c.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked reader")
	}
}

func TestFrameCapacity(t *testing.T) {
	for _, size := range []int{2048, 4096, 16384, 32768, 65535} {
		for _, extra := range []int{16, frameOverhead, responseOverhead} {
			b := takeFrame(size + extra)
			if b.RawCap() != size+responseOverhead || len(b.Bytes()) != size+extra {
				t.Fatal(size, extra, b.RawCap())
			}
			b.Release()
		}
	}
}

func TestAEADWriteBatch(t *testing.T) {
	const frame = 16383
	for _, method := range []string{"aes-128-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305"} {
		t.Run(method, func(t *testing.T) {
			const key = "AQEBAQEBAQEBAQEBAQEBAQ=="
			client, err := (Adapter{}).Client(option.Proxy{Method: method, Password: key})
			if err != nil {
				t.Fatal(err)
			}
			w := new(streamWire)
			c, err := client.EarlyTCP(w, netip.MustParseAddrPort("127.0.0.1:443"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if _, err = c.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, 4*frame+5)
			for i := range data {
				data[i] = byte(i)
			}
			cred := adapter.Credentials{Users: map[int64]adapter.Credential{7: {Key: key}}}
			handle := adapter.Handle{Stream: func(_ context.Context, _ int64, conn net.Conn, _ adapter.Destination) error {
				if _, err := conn.Write([]byte{2}); err != nil {
					return err
				}
				if w.writes != 2 {
					t.Fatal("first response", w.writes)
				}
				n, err := conn.Write(data)
				if err != nil || n != len(data) {
					t.Fatal(n, err)
				}
				return nil
			}}
			s, err := (Adapter{}).New(option.Inbound{Method: method}, cred, handle)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.TCP(t.Context(), w); err != nil {
				t.Fatal(err)
			}
			var first [1]byte
			if _, err = io.ReadFull(c, first[:]); err != nil || first[0] != 2 {
				t.Fatal(first, err)
			}
			got := make([]byte, len(data))
			for offset := 0; offset < len(got); {
				n, err := c.Read(got[offset:])
				if err != nil || n != min(frame, len(got)-offset) {
					t.Fatal(offset, n, err)
				}
				offset += n
			}
			if !bytes.Equal(data, got) || w.writes != 5 {
				t.Fatal("response or write count", w.writes)
			}
		})
	}
}

func TestStreamReadAhead(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "2022-blake3-aes-128-gcm"} {
		t.Run(method, func(t *testing.T) {
			const key = "AQEBAQEBAQEBAQEBAQEBAQ=="
			client, err := (Adapter{}).Client(option.Proxy{Method: method, Password: key})
			if err != nil {
				t.Fatal(err)
			}
			w := new(handshakeWire)
			c, err := client.TCP(w, netip.MustParseAddrPort("127.0.0.1:443"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			size := 16383
			if method == "2022-blake3-aes-128-gcm" {
				size = 65535
			}
			large := bytes.Repeat([]byte{1}, size)
			frames := [][]byte{large, large, large, {2}, bytes.Repeat([]byte{3}, 256)}
			for _, data := range frames {
				if _, err = c.Write(data); err != nil {
					t.Fatal(err)
				}
			}
			input := new(gatedWire)
			input.data.Write(w.data.Bytes())
			cred := adapter.Credentials{Users: map[int64]adapter.Credential{7: {Key: key}}}
			handle := adapter.Handle{Stream: func(_ context.Context, _ int64, conn net.Conn, _ adapter.Destination) error {
				src := conn.(adapter.StreamReader)
				for i, want := range frames {
					before := input.reads
					var b adapter.Buffer
					var err error
					buffered := i == 3 && size == 65535 || i == 2 && size == 16383
					if buffered {
						b, err = conn.(adapter.BufferedStreamReader).TryReadChunk()
					} else {
						b, err = src.ReadChunk()
					}
					if err != nil || b == nil {
						t.Fatal(i, err)
					}
					ok := bytes.Equal(b.Bytes(), want)
					b.Release()
					if !ok {
						t.Fatal("frame contents", i)
					}
					if i == 2 && size == 65535 && input.reads-before != 1 {
						t.Fatal("large frame reads", input.reads-before)
					}
					if buffered && input.reads != before {
						t.Fatal("buffered tail read from underlying connection")
					}
				}
				return nil
			}}
			s, err := (Adapter{}).New(option.Inbound{Method: method, Users: []option.User{{ID: 7}}}, cred, handle)
			if err != nil {
				t.Fatal(err)
			}
			if s.Retire != nil {
				defer s.Retire()
			}
			if err = s.TCP(t.Context(), input); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type shortStreamWire struct {
	handshakeWire
	limit int
	err   error
}

func (w *shortStreamWire) Write(p []byte) (int, error) {
	if w.limit == 0 {
		return w.handshakeWire.Write(p)
	}
	return min(w.limit, len(p)), w.err
}

func TestAEADBulkWriter(t *testing.T) {
	method, err := classicMethod("aes-128-gcm")
	if err != nil {
		t.Fatal(err)
	}
	wire := new(streamWire)
	input := streamInput(wire, wire)
	defer releaseInput(input)
	output := &shortStreamWire{limit: 16383 + frameOverhead, err: io.ErrClosedPipe}
	c := &aeadStream{aeadInput: aeadInput{BufferedConn: input}, method: method, key: make([]byte, method.size), output: output}
	if n, err := c.Write([]byte{1}); err != nil || n != 1 || wire.writes != 1 {
		t.Fatal(n, err, wire.writes)
	}
	if n, err := c.Write(make([]byte, smallFrameSize-frameOverhead)); err != nil || n != smallFrameSize-frameOverhead || wire.writes != 2 {
		t.Fatal(n, err, wire.writes)
	}
	if n, err := c.Write(make([]byte, 2*16383)); err != io.ErrClosedPipe || n != 16383 || wire.writes != 2 {
		t.Fatal(n, err, wire.writes)
	}
}

func TestStream2022BufferedPayloadError(t *testing.T) {
	reader, err := streamCipher(make([]byte, 16), make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	w := new(streamWire)
	input := streamInput(w, w)
	defer releaseInput(input)
	c := &stream2022{BufferedConn: input, reader: reader, bulk: w, pendingSize: 1, nextEnd: 17}
	if b, err := c.TryReadChunk(); err == nil || b != nil {
		t.Fatalf("unexpected buffered payload %T, error %v", b, err)
	}
}

func TestFrameAppendTail(t *testing.T) {
	f := takeFrame(65535)
	defer f.Release()
	f.pos = len(f.data) - 1
	f.data[f.pos] = 42
	buf := &f.data[0]
	tail := bytes.Repeat([]byte{1}, frameOverhead)
	if f.AppendTail(append(tail, 2)) || len(f.Bytes()) != 1 {
		t.Fatal("oversized tail")
	}
	if !f.AppendTail(tail) || &f.data[0] != buf || !bytes.Equal(f.Bytes(), append([]byte{42}, tail...)) {
		t.Fatal("tail order")
	}
	f.data = f.data[:cap(f.data)]
	if f.AppendTail([]byte{1}) || &f.data[0] != buf {
		t.Fatal("frame capacity")
	}
}

func TestAEADBatchShortWrite(t *testing.T) {
	const frame = 16383
	method, err := classicMethod("aes-128-gcm")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		limit int
		err   error
		want  int
	}{
		{frame + frameOverhead - 1, nil, 0},
		{frame + frameOverhead, nil, frame},
		{frame + frameOverhead + 1, io.ErrClosedPipe, frame},
		{2 * (frame + frameOverhead), io.ErrClosedPipe, 2 * frame},
	} {
		w := new(shortStreamWire)
		input := streamInput(w, w)
		c := &aeadStream{aeadInput: aeadInput{BufferedConn: input}, method: method, key: make([]byte, method.size)}
		if _, err := c.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		w.limit, w.err = tc.limit, tc.err
		n, err := c.Write(make([]byte, 2*frame))
		releaseInput(input)
		wantErr := tc.err
		if wantErr == nil {
			wantErr = io.ErrShortWrite
		}
		if err != wantErr || n != tc.want {
			t.Fatal(tc.limit, n, err)
		}
	}
}

func TestAEADPartialReadAhead(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305"} {
		t.Run(method, func(t *testing.T) {
			const key = "AQEBAQEBAQEBAQEBAQEBAQ=="
			client, err := (Adapter{}).Client(option.Proxy{Method: method, Password: key})
			if err != nil {
				t.Fatal(err)
			}
			w := new(handshakeWire)
			c, err := client.TCP(w, netip.MustParseAddrPort("127.0.0.1:443"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			data := bytes.Repeat([]byte{7}, 16383)
			var start int
			for range 3 {
				start = w.data.Len()
				if _, err = c.Write(data); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = c.Write([]byte{9}); err != nil {
				t.Fatal(err)
			}
			raw := w.data.Bytes()
			cred := adapter.Credentials{Users: map[int64]adapter.Credential{7: {Key: key}}}
			for _, tc := range []struct {
				cut int
				eof bool
			}{{1, false}, {18, false}, {4096, false}, {len(data) + frameOverhead - 1, false}, {4096, true}} {
				input := new(gatedWire)
				end := start + tc.cut
				input.data.Write(raw[:end])
				h := adapter.Handle{Stream: func(_ context.Context, _ int64, conn net.Conn, _ adapter.Destination) error {
					src := conn.(adapter.BufferedStreamReader)
					for range 2 {
						b, err := src.ReadChunk()
						if err != nil {
							return err
						}
						ok := bytes.Equal(b.Bytes(), data)
						b.Release()
						if !ok {
							return errors.New("incorrect full frame")
						}
					}
					before := input.reads
					for range 2 {
						if b, err := src.TryReadChunk(); err != nil || b != nil || input.reads != before {
							t.Fatal("partial frame", tc.cut, err)
						}
					}
					if tc.eof {
						input.tail = []byte{}
						if b, err := src.ReadChunk(); err != io.ErrUnexpectedEOF || b != nil {
							t.Fatal("truncated frame", err)
						}
						return nil
					}
					input.tail = raw[end:]
					input.data.Write(input.tail)
					got, err := io.ReadAll(conn)
					if err != nil || len(got) != len(data)+1 || !bytes.Equal(got[:len(data)], data) || got[len(data)] != 9 {
						t.Fatal("incorrect tail", tc.cut, err)
					}
					return nil
				}}
				s, err := (Adapter{}).New(option.Inbound{Method: method, Users: []option.User{{ID: 7}}}, cred, h)
				if err != nil {
					t.Fatal(err)
				}
				if s.Retire != nil {
					defer s.Retire()
				}
				if err = s.TCP(t.Context(), input); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
