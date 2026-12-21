package snell

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"mio/protocol/singbridge"
)

func TestUploadReadAhead(t *testing.T) {
	client, raw := tcpPair(t)
	input := singbridge.NewFrameConn(raw)
	r := uploadReader(input).(*frameReader)
	data := bytes.Repeat([]byte{7, 11, 13, 17, 19}, 1800)
	if _, err := client.Write(data[:13]); err != nil {
		t.Fatal(err)
	}
	if _, err := input.Reader.Peek(13); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(data[13:]); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(data))
	start := 0
	for _, end := range []int{4096, 4101, 4120, 8192, len(data)} {
		if _, err := io.ReadFull(r, got[start:end]); err != nil {
			t.Fatal(start, end, err)
		}
		start = end
	}
	if !bytes.Equal(got, data) || r.body != nil {
		t.Fatal("incorrect or retained upload data")
	}
	if err := raw.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := r.Read(got); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("deadline", n, err)
	}
	if err := raw.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := r.Read(got); n != 0 || err != io.EOF {
		t.Fatal("end of upload", n, err)
	}
}
