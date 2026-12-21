package snell

import (
	"io"
	"net"
	"syscall"

	"golang.org/x/sys/unix"

	"mio/protocol/singbridge"
)

func init() {
	newV5Reader = uploadReader
}

type frameReader struct {
	input   *singbridge.BufferedConn
	raw     syscall.RawConn
	next    [128]byte
	pending []byte
	read    func(uintptr) bool
	body    []byte
	n       int
	err     error
}

func uploadReader(input *singbridge.BufferedConn) io.Reader {
	tcp, ok := input.Conn.(*net.TCPConn)
	if !ok {
		return input
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return input
	}
	r := &frameReader{input: input, raw: raw}
	r.read = r.readv
	return r
}

func (r *frameReader) readv(fd uintptr) bool {
	for {
		r.n, r.err = unix.Readv(int(fd), [][]byte{r.body, r.next[:]})
		if r.err != unix.EINTR {
			return r.err != unix.EAGAIN
		}
	}
}

func (r *frameReader) Read(p []byte) (int, error) {
	if len(r.pending) > 0 {
		n := copy(p, r.pending)
		r.pending = r.pending[n:]
		return n, nil
	}
	if len(p) < r.input.Reader.Size() || r.input.Reader.Buffered() > 0 || r.raw == nil {
		return r.input.Read(p)
	}
	r.body = p
	err := r.raw.Read(r.read)
	r.body = nil
	if err != nil {
		return 0, err
	}
	switch r.err {
	case unix.ENOSYS, unix.EPERM:
		r.raw = nil
		return r.input.Read(p)
	case nil:
	default:
		return 0, r.err
	}
	n := r.n
	if n == 0 {
		return 0, io.EOF
	}
	if n > len(p) {
		r.pending = r.next[:n-len(p)]
		n = len(p)
	}
	return n, nil
}
