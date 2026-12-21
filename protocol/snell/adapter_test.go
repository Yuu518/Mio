package snell

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-snell/snellv6"

	"mio/config"
	"mio/protocol"
	"mio/protocol/testclient"
)

type countedConn struct {
	net.Conn
	reads int
}

func (c *countedConn) Read(p []byte) (int, error) {
	c.reads++
	return c.Conn.Read(p)
}

func TestPanelActivity(t *testing.T) {
	var cred protocol.Credentials
	edit := cred.Indexed.Edit()
	for id, key := range []string{"first-password", "second-password", "third-password", "fourth-password"} {
		edit.Set(int64(id+1), protocol.Credential{Key: key})
	}
	cred.Indexed = edit.Finish()
	start := (*activity)(nil).update(cred, nil, nil)
	for _, id := range []int64{1, 1, 1, 2, 3, 4, 4} {
		start.record(id)
	}
	edit.Set(1, protocol.Credential{Key: "new-password"})
	edit.Set(2, protocol.Credential{})
	edit.Set(5, protocol.Credential{Key: "fifth-password"})
	next := protocol.Credentials{Indexed: edit.Finish()}
	ids := []int64{1, 3, 4, 5}
	keys := make([]string, len(ids))
	current := start.update(next, ids, keys)
	if ids[0] != 4 || ids[1] != 3 || len(current.hits) != 2 || current.hits[4] != 2 || current.hits[3] != 1 {
		t.Fatal(ids, current.hits)
	}
	for i, id := range ids {
		if keys[i] != next.Key(id) {
			t.Fatal("credential order mismatch")
		}
	}
	for _, version := range []int{5, 6} {
		server, err := (Adapter{}).New(config.Inbound{Version: version, Authentication: "psk"}, cred, protocol.Handle{})
		if err != nil || server.Rekey == nil {
			t.Fatal("missing panel update", err)
		}
		updated, err := server.Rekey(next)
		if err != nil || updated == server || updated.Rekey == nil {
			t.Fatal("missing isolated service", err)
		}
		edit.Set(5, protocol.Credential{Key: "third-password"})
		if _, err := updated.Rekey(protocol.Credentials{Indexed: edit.Finish()}); err == nil {
			t.Fatal("duplicate PSK accepted")
		}
	}
}

func TestPacketStream(t *testing.T) {
	const key = "snell-test-password"
	for _, tc := range []struct {
		name    string
		version int
		mode    string
	}{{"snell5", 5, ""}, {"snell6", 6, ""}, {"snell6-unshaped", 6, "unshaped"}} {
		t.Run(tc.name, func(t *testing.T) {
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			left.SetDeadline(time.Now().Add(3 * time.Second))
			right.SetDeadline(time.Now().Add(3 * time.Second))
			in := config.Inbound{Version: tc.version, Mode: tc.mode, UserID: 7}
			cred := protocol.Credentials{Users: map[int64]protocol.Credential{7: {Key: key}}}
			targets := []string{"127.0.0.1:53", "[2001:db8::1]:443", "127.0.0.1:1234"}
			sizes := []int{128, 4096, 512}
			h := protocol.Handle{Packet: func(_ context.Context, id int64, _ netip.Addr, local protocol.Datagrams) error {
				reader, ok := local.(protocol.DatagramReader)
				if !ok || id != 7 {
					t.Error("missing packet reader or wrong id")
					return errors.New("packet stream")
				}
				for i, target := range targets {
					b, addr, err := reader.ReadDatagram()
					if err != nil {
						return err
					}
					if addr != target || len(b.Bytes()) != sizes[i] {
						t.Error(i, addr, len(b.Bytes()))
					}
					_, err = local.WriteTo(b.Bytes(), addr)
					b.Release()
					if err != nil {
						return err
					}
				}
				return nil
			}}
			server, err := (Adapter{}).New(in, cred, h)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				err := server.TCP(t.Context(), left)
				left.Close()
				done <- err
			}()
			var client net.PacketConn
			if tc.mode == "unshaped" {
				cl, e := snellv6.NewClient(snellv6.ClientOptions{PSK: []byte(key), Mode: snellv6.ModeUnshaped})
				if e != nil {
					t.Fatal(e)
				}
				client, err = cl.DialPacketConn(right)
			} else {
				client, err = testclient.Packet(right, netip.AddrPort{}, tc.name, key, "")
			}
			if err != nil {
				t.Fatal(err)
			}
			for i, target := range targets {
				payload := bytes.Repeat([]byte{byte(41 + i)}, sizes[i])
				dst := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(target))
				written := make(chan error, 1)
				go func() {
					_, err := client.WriteTo(payload, dst)
					written <- err
				}()
				data := make([]byte, 8192)
				n, src, err := client.ReadFrom(data)
				if err != nil || src.String() != target || !bytes.Equal(data[:n], payload) {
					t.Fatal(i, n, src, err)
				}
				if err = <-written; err != nil {
					t.Fatal(err)
				}
			}
			right.Close()
			if err = <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSmallUploadReads(t *testing.T) {
	const key = "snell-test-password"
	for _, tc := range []struct {
		name    string
		version int
		mode    string
	}{{"snell5", 5, ""}, {"snell6", 6, "default"}, {"snell6-unshaped", 6, "unshaped"}} {
		t.Run(tc.name, func(t *testing.T) {
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			left.SetDeadline(time.Now().Add(3 * time.Second))
			right.SetDeadline(time.Now().Add(3 * time.Second))
			raw := &countedConn{Conn: left}
			in := config.Inbound{Version: tc.version, Mode: tc.mode, UserID: 7}
			cred := protocol.Credentials{Users: map[int64]protocol.Credential{7: {Key: key}}}
			payload := bytes.Repeat([]byte{42}, 128)
			var server *protocol.Server
			h := protocol.Handle{Stream: func(_ context.Context, id int64, c net.Conn, dst protocol.Destination) error {
				if id != 7 || dst.Port != 443 {
					t.Error(id, dst)
				}
				c, err := server.Connected(c, nil)
				if err != nil {
					return err
				}
				reader, ok := c.(protocol.StreamReader)
				if !ok {
					return errors.New("missing Snell frame reader")
				}
				start := raw.reads
				b, err := reader.ReadChunk()
				if err != nil {
					return err
				}
				defer b.Release()
				data := b.Bytes()
				if !bytes.Equal(data, payload) || raw.reads-start > 1 {
					t.Errorf("small frame required %d reads", raw.reads-start)
				}
				if tc.version == 6 {
					writer, ok := c.(protocol.StreamWriter)
					if !ok {
						return errors.New("missing Snell record writer")
					}
					window, write := writer.PrepareWrite(make([]byte, 8192))
					if len(window) >= 8192 || len(window) < len(data) {
						return errors.New("unexpected small buffer headroom")
					}
					_, err = write(window[:copy(window, data)])
					return err
				}
				_, err = c.Write(data)
				return err
			}}
			var err error
			server, err = (Adapter{}).New(in, cred, h)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				err := server.TCP(t.Context(), raw)
				left.Close()
				done <- err
			}()
			c, err := testclient.Dial(right, netip.MustParseAddrPort("127.0.0.1:443"), tc.name, key, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.Write(payload); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, len(payload))
			if _, err = io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, payload) {
				t.Fatal("reply", err)
			}
			if tc.version == 6 {
				closed := make(chan error, 1)
				go func() { closed <- c.(interface{ CloseWrite() error }).CloseWrite() }()
				if _, err = c.Read(reply); err != io.EOF {
					t.Fatal("end of response", err)
				}
				if err = <-closed; err != nil {
					t.Fatal(err)
				}
			}
			right.Close()
			if err = <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	raw, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	deadline := time.Now().Add(5 * time.Second)
	raw.SetDeadline(deadline)
	client.SetDeadline(deadline)
	return client, raw
}

func TestUploadRecords(t *testing.T) {
	const key = "snell-upload-test"
	for _, tc := range []struct {
		name    string
		version int
		mode    string
	}{{"snell5", 5, ""}, {"snell6-unshaped", 6, "unshaped"}} {
		t.Run(tc.name, func(t *testing.T) {
			client, raw := tcpPair(t)
			payload := bytes.Repeat([]byte{2, 3, 5, 7, 11, 13, 17}, 40000)
			sizes := []int{17, 262144, 1, 16383, 65535, 2047, len(payload)}
			var server *protocol.Server
			h := protocol.Handle{Stream: func(_ context.Context, _ int64, c net.Conn, _ protocol.Destination) error {
				c, err := server.Connected(c, nil)
				if err != nil {
					return err
				}
				reader := c.(protocol.StreamReader)
				for i, size := range sizes {
					want := payload[:size]
					for len(want) > 0 {
						b, err := reader.ReadChunk()
						if err != nil {
							return err
						}
						n := len(b.Bytes())
						match := n > 0 && bytes.HasPrefix(want, b.Bytes())
						b.Release()
						if !match {
							return errors.New("incorrect upload data")
						}
						want = want[n:]
					}
					if _, err := c.Write([]byte{byte(i)}); err != nil {
						return err
					}
				}
				return nil
			}}
			in := config.Inbound{Version: tc.version, Mode: tc.mode, UserID: 7}
			cred := protocol.Credentials{Users: map[int64]protocol.Credential{7: {Key: key}}}
			var err error
			server, err = (Adapter{}).New(in, cred, h)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- server.TCP(t.Context(), raw)
				raw.Close()
			}()
			c, err := testclient.Dial(client, netip.MustParseAddrPort("127.0.0.1:443"), tc.name, key, "")
			if err != nil {
				t.Fatal(err)
			}
			for i, size := range sizes {
				if n, err := c.Write(payload[:size]); err != nil || n != size {
					t.Fatal("upload", size, n, err)
				}
				var ack [1]byte
				if _, err := io.ReadFull(c, ack[:]); err != nil || ack[0] != byte(i) {
					t.Fatal("ack", size, ack, err)
				}
			}
			if tc.version == 6 {
				if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Read(make([]byte, 1)); err != io.EOF {
					t.Fatal("end of response", err)
				}
			}
			client.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRecordWrites(t *testing.T) {
	const key = "snell-record-test"
	for _, mode := range []string{"default", "unshaped"} {
		t.Run(mode, func(t *testing.T) {
			client, raw := tcpPair(t)
			payload := bytes.Repeat([]byte{1, 4, 9, 16, 25}, 12000)
			sizes := []int{len(payload), 128, 32768, 1000, len(payload)}
			var server *protocol.Server
			h := protocol.Handle{Stream: func(_ context.Context, _ int64, c net.Conn, _ protocol.Destination) error {
				c, err := server.Connected(c, nil)
				if err != nil {
					return err
				}
				s := c.(*recordStream)
				if s.input == nil || s.YieldAfterChunk(false) {
					return errors.New("unexpected Snell read path")
				}
				if (s.vector != nil) != (mode == "default") || s.PreferLargeBuffer() != (mode == "default") {
					return errors.New("unexpected Snell write path")
				}
				window, write := s.PrepareWrite(make([]byte, 65536))
				if len(window) >= 65536 || len(window) < len(payload) {
					return errors.New("unexpected large buffer headroom")
				}
				for _, size := range sizes {
					copy(window, payload[:size])
					if n, err := write(window[:size]); err != nil || n != size {
						return errors.New("incomplete Snell write")
					}
				}
				return nil
			}}
			cred := protocol.Credentials{Users: map[int64]protocol.Credential{7: {Key: key}}}
			var err error
			server, err = (Adapter{}).New(config.Inbound{Version: 6, Mode: mode, UserID: 7}, cred, h)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- server.TCP(t.Context(), raw)
				raw.Close()
			}()
			name := "snell6"
			if mode == "unshaped" {
				name += "-unshaped"
			}
			c, err := testclient.Dial(client, netip.MustParseAddrPort("127.0.0.1:443"), name, key, "")
			if err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, len(payload))
			for _, size := range sizes {
				if _, err = io.ReadFull(c, reply[:size]); err != nil || !bytes.Equal(reply[:size], payload[:size]) {
					t.Fatal(size, err)
				}
			}
			if err = c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err = c.Read(reply); err != io.EOF {
				t.Fatal("end of response", err)
			}
			client.Close()
			if err = <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
