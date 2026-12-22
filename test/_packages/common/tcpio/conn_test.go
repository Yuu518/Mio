package tcpio

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func pair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

func TestStream(t *testing.T) {
	a, b := pair(t)
	out, in := New(a), New(b)
	if wrap != nil && (out == a || in == b) {
		t.Fatal("missing TCP fast path")
	}
	data := make([]byte, 128<<10)
	for i := range data {
		data[i] = byte(i)
	}
	buf := make([]byte, len(data))
	if wrap != nil {
		b.SetReadDeadline(time.Now().Add(time.Second))
		if n, err := in.Read(nil); n != 0 || err != nil {
			t.Fatal(n, err)
		}
	}
	for _, size := range []int{18, len(buf)} {
		b.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
		if n, err := in.Read(buf[:size]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(size, n, err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	for _, size := range []int{0, 1, 17, 18, 32, 64, 2082, 8191, 8192, 16383, 65535, len(data)} {
		done := make(chan error, 1)
		go func() {
			n, err := out.Write(data[:size])
			if err == nil && n != size {
				err = io.ErrShortWrite
			}
			done <- err
		}()
		clear(buf)
		if _, err := io.ReadFull(in, buf[:size]); err != nil || !bytes.Equal(buf[:size], data[:size]) {
			t.Fatal(size, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if err := a.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := in.Read(buf); n != 0 || err != io.EOF {
		t.Fatal(n, err)
	}
}

func TestWriteDeadline(t *testing.T) {
	if wrap == nil {
		t.Skip("TCP fast path unavailable")
	}
	a, b := pair(t)
	if err := a.SetWriteBuffer(8192); err != nil {
		t.Fatal(err)
	}
	out := New(a)
	p := bytes.Repeat([]byte{42}, 128<<10)
	a.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	total := 0
	for total < 16<<20 {
		n, err := out.Write(p)
		total += n
		if err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) || n < 0 || n > len(p) {
				t.Fatal(n, err)
			}
			break
		}
		if n != len(p) {
			t.Fatal(n)
		}
	}
	if total == 0 || total >= 16<<20 {
		t.Fatal(total)
	}
	if err := a.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	b.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := io.Copy(io.Discard, b)
	if err != nil || n != int64(total) {
		t.Fatal(total, n, err)
	}
}

func TestFallback(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if New(a) != a {
		t.Fatal("wrapped non-TCP connection")
	}
}

func TestWriteBuffers(t *testing.T) {
	if wrap == nil {
		t.Skip("TCP fast path unavailable")
	}
	a, b := pair(t)
	out, ok := New(a).(interface {
		WriteBuffers(*net.Buffers) (int64, error)
	})
	if !ok {
		t.Fatal("missing TCP vector writer")
	}
	if err := a.SetWriteBuffer(8192); err != nil {
		t.Fatal(err)
	}
	var data net.Buffers
	for i, n := range []int{1, 16383, 0, 3, 65535, 17, 8192, 32} {
		data = append(data, bytes.Repeat([]byte{byte(i + 1)}, n))
	}
	want := bytes.Join(data, nil)
	var sent int
	a.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	for sent < 16<<20 {
		v := append(net.Buffers(nil), data...)
		n, err := out.WriteBuffers(&v)
		if n < 0 || n > int64(len(want)) {
			t.Fatal(n)
		}
		sent += int(n)
		if err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
			break
		}
		if int(n) != len(want) {
			t.Fatal(n)
		}
	}
	if sent == 0 || sent >= 16<<20 {
		t.Fatal(sent)
	}
	if err := a.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	b.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(b)
	if err != nil || len(got) != sent || !bytes.Equal(got, bytes.Repeat(want, sent/len(want)+1)[:sent]) {
		t.Fatal(sent, len(got), err)
	}
}
