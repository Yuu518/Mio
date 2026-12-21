package testclient

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

type gunConn struct {
	net.Conn
	input   *bufio.Reader
	left    int
	writeMu sync.Mutex
	scratch []byte
}

func (g *gunConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for g.left == 0 {
		var head [5]byte
		if _, err := io.ReadFull(g.input, head[:]); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(head[1:])
		if head[0] != 0 || size > 4<<20 {
			return 0, errors.New("invalid gRPC message")
		}
		if size == 0 {
			continue
		}
		field, err := g.input.ReadByte()
		if err != nil || field != 10 {
			return 0, errors.New("invalid gRPC field")
		}
		n, err := binary.ReadUvarint(g.input)
		if err != nil || n > uint64(size) || n+1+uint64(len(binary.AppendUvarint(nil, n))) != uint64(size) {
			return 0, errors.New("invalid gRPC payload size")
		}
		g.left = int(n)
	}
	n, err := g.input.Read(p[:min(g.left, len(p))])
	g.left -= n
	return n, err
}

func (g *gunConn) Write(p []byte) (int, error) {
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := min(len(p), 32<<10)
		var hdr [16]byte
		hdr[5] = 10
		head := binary.AppendUvarint(hdr[:6], uint64(chunk))
		binary.BigEndian.PutUint32(head[1:5], uint32(len(head)-5+chunk))
		need := len(head) + chunk
		if cap(g.scratch) < need {
			g.scratch = make([]byte, need)
		}
		frame := g.scratch[:need]
		copy(frame, head)
		copy(frame[len(head):], p[:chunk])
		n, err := g.Conn.Write(frame)
		if err != nil {
			if n > len(head) {
				total += n - len(head)
			}
			return total, err
		}
		if n != len(frame) {
			return total, io.ErrShortWrite
		}
		total += chunk
		p = p[chunk:]
	}
	return total, nil
}
