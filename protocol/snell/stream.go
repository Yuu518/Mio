package snell

import (
	"io"
	"net"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"

	"mio/protocol"
	"mio/protocol/singbridge"
)

var newV5Reader func(*singbridge.BufferedConn) io.Reader

type uploadConn struct {
	*singbridge.BufferedConn
	start  func(*singbridge.BufferedConn) io.Reader
	reader io.Reader
}

func (c *uploadConn) Read(p []byte) (int, error) {
	if c.reader == nil {
		return c.BufferedConn.Read(p)
	}
	return c.reader.Read(p)
}

type unshapedReader struct {
	input *singbridge.BufferedConn
	large bool
}

func newUnshapedReader(input *singbridge.BufferedConn) io.Reader {
	return &unshapedReader{input: input}
}

func (r *unshapedReader) Read(p []byte) (int, error) {
	direct := r.large && r.input.Reader.Buffered() == 0
	r.large = len(p) >= r.input.Reader.Size()
	if direct {
		return r.input.Conn.Read(p)
	}
	return r.input.Read(p)
}

type recordConn struct{ *singbridge.BufferedConn }

func (c *recordConn) CreateVectorisedWriter() (N.VectorisedWriter, bool) {
	if tcp, ok := c.Conn.(*net.TCPConn); ok {
		return bufio.CreateVectorisedWriter(tcp)
	}
	return nil, false
}

type bufferedStream struct {
	net.Conn
	reader N.ReadWaiter
	input  *singbridge.BufferedConn
}

type recordStream struct {
	*bufferedStream
	writer      N.ExtendedWriter
	vector      N.VectorisedWriter
	mtu         int
	shaped      bool
	front, rear int
}

func (s *recordStream) YieldAfterChunk(active bool) bool {
	if s.input == nil {
		return active
	}
	return s.input.YieldAfterFrame(active, snell.HeaderCipherLen) || s.shaped && active
}

func (s *recordStream) PreferLargeBuffer() bool { return s.shaped }

func (s *recordStream) PrepareWrite(data []byte) ([]byte, func([]byte) (int, error)) {
	if s.front+s.rear >= len(data) {
		return data, s.Conn.Write
	}
	b := buf.With(data)
	batch := []*buf.Buffer{b}
	return data[s.front : len(data)-s.rear], func(p []byte) (int, error) {
		b.Resize(s.front, len(p))
		var err error
		if s.vector != nil && len(p) > s.mtu {
			err = s.vector.WriteVectorised(batch)
		} else {
			err = s.writer.WriteBuffer(b)
		}
		if err != nil {
			return 0, err
		}
		return len(p), nil
	}
}

func bufferedRecords(local, remote net.Conn, shaped bool) (net.Conn, error) {
	c, err := buffered(local, remote)
	stream, ok := c.(*bufferedStream)
	writer, writable := local.(N.ExtendedWriter)
	if err != nil || !ok || !writable {
		return c, err
	}
	s := &recordStream{
		bufferedStream: stream,
		writer:         writer,
		shaped:         shaped,
		mtu:            N.CalculateMTU(nil, local),
		front:          N.CalculateFrontHeadroom(local),
		rear:           N.CalculateRearHeadroom(local),
	}
	if shaped && s.mtu > 0 {
		s.vector, _ = bufio.CreateVectorisedWriter(local)
	}
	return s, nil
}

func buffered(local, _ net.Conn) (net.Conn, error) {
	reader, ok := local.(N.ReadWaiter)
	if !ok || reader.InitializeReadWaiter(N.ReadWaitOptions{}) {
		return local, nil
	}
	s := &bufferedStream{Conn: local, reader: reader}
	if upstream, ok := local.(interface{ Upstream() any }); ok {
		switch raw := upstream.Upstream().(type) {
		case *uploadConn:
			if raw.reader == nil {
				raw.reader = raw.start(raw.BufferedConn)
			}
			s.input = raw.BufferedConn
		case *recordConn:
			s.input = raw.BufferedConn
		case *singbridge.BufferedConn:
			s.input = raw
		}
	}
	return s, nil
}

func (s *bufferedStream) ReadChunk() (protocol.Buffer, error) {
	b, err := s.reader.WaitReadBuffer()
	if b == nil {
		return nil, err
	}
	return b, err
}

func (s *bufferedStream) CloseWrite() error {
	if w, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}
