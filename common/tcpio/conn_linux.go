package tcpio

import (
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"unsafe"
)

type stream struct {
	tcp *net.TCPConn
	raw syscall.RawConn
}

type operation struct {
	data     []byte
	n        int
	err      syscall.Errno
	callback func(uintptr) bool
}

var recvfrom, sendto, sendmsg uintptr

func enable(read, write, vector uintptr) {
	recvfrom, sendto, sendmsg = read, write, vector
	wrap = func(t *net.TCPConn) io.ReadWriter {
		raw, err := t.SyscallConn()
		if err != nil {
			return t
		}
		return &stream{tcp: t, raw: raw}
	}
}

var reads = sync.Pool{New: func() any {
	op := new(operation)
	op.callback = op.receive
	return op
}}

var writes = sync.Pool{New: func() any {
	op := new(operation)
	op.callback = op.send
	return op
}}

func (o *operation) receive(fd uintptr) bool {
	for {
		n, _, err := syscall.RawSyscall6(recvfrom, fd, uintptr(unsafe.Pointer(&o.data[0])), uintptr(len(o.data)), syscall.MSG_DONTWAIT, 0, 0)
		switch err {
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			return false
		case 0:
			o.n = int(n)
		default:
			o.err = err
		}
		return true
	}
}

func (o *operation) send(fd uintptr) bool {
	for o.n < len(o.data) {
		n, _, err := syscall.RawSyscall6(sendto, fd, uintptr(unsafe.Pointer(&o.data[o.n])), uintptr(len(o.data)-o.n), syscall.MSG_NOSIGNAL|syscall.MSG_DONTWAIT, 0, 0)
		switch err {
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			return false
		case 0:
			if n == 0 {
				return true
			}
			o.n += int(n)
		default:
			o.err = err
			return true
		}
	}
	return true
}

func unsupported(err syscall.Errno) bool {
	return err == syscall.ENOSYS || err == syscall.EPERM || err == syscall.EOPNOTSUPP
}

func (s *stream) Read(p []byte) (int, error) {
	if len(p) == 0 || len(p) > 128<<10 {
		return s.tcp.Read(p)
	}
	op := reads.Get().(*operation)
	op.data, op.n, op.err = p, 0, 0
	err := s.raw.Read(op.callback)
	n, errno := op.n, op.err
	op.data = nil
	reads.Put(op)
	if err != nil {
		return n, err
	}
	if errno != 0 {
		if unsupported(errno) {
			return s.tcp.Read(p)
		}
		return 0, s.opError("read", "recvfrom", errno)
	}
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

func (s *stream) Write(p []byte) (int, error) {
	if len(p) == 0 || len(p) > 128<<10 {
		return s.tcp.Write(p)
	}
	op := writes.Get().(*operation)
	op.data, op.n, op.err = p, 0, 0
	err := s.raw.Write(op.callback)
	n, errno := op.n, op.err
	op.data = nil
	writes.Put(op)
	if err != nil {
		return n, err
	}
	if errno != 0 {
		if unsupported(errno) {
			m, err := s.tcp.Write(p[n:])
			return n + m, err
		}
		return n, s.opError("write", "sendto", errno)
	}
	if n != len(p) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

const maxBuffers = 8

type vector struct {
	items    [maxBuffers]syscall.Iovec
	first    int
	msg      syscall.Msghdr
	n        int
	err      syscall.Errno
	callback func(uintptr) bool
}

var vectors = sync.Pool{New: func() any {
	v := new(vector)
	v.callback = v.send
	return v
}}

func (v *vector) send(fd uintptr) bool {
	for v.msg.Iovlen > 0 {
		v.msg.Iov = &v.items[v.first]
		n, _, err := syscall.RawSyscall(sendmsg, fd, uintptr(unsafe.Pointer(&v.msg)), syscall.MSG_NOSIGNAL|syscall.MSG_DONTWAIT)
		switch err {
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			return false
		case 0:
			if n == 0 {
				return true
			}
		default:
			v.err = err
			return true
		}
		v.n += int(n)
		for n > 0 {
			item := &v.items[v.first]
			if n < uintptr(item.Len) {
				item.Base = (*byte)(unsafe.Add(unsafe.Pointer(item.Base), n))
				item.SetLen(int(uintptr(item.Len) - n))
				break
			}
			n -= uintptr(item.Len)
			v.first++
			v.msg.Iovlen--
		}
	}
	return true
}

func (s *stream) WriteBuffers(bufs *net.Buffers) (int64, error) {
	if len(*bufs) > maxBuffers {
		return bufs.WriteTo(s.tcp)
	}
	total := 0
	for _, p := range *bufs {
		if len(p) > 128<<10-total {
			return bufs.WriteTo(s.tcp)
		}
		total += len(p)
	}
	if total == 0 {
		return 0, nil
	}
	v := vectors.Get().(*vector)
	for _, p := range *bufs {
		if len(p) == 0 {
			continue
		}
		item := &v.items[v.msg.Iovlen]
		item.Base = &p[0]
		item.SetLen(len(p))
		v.msg.Iovlen++
	}
	err := s.raw.Write(v.callback)
	n, errno := v.n, v.err
	clear(v.items[:])
	v.msg, v.first, v.n, v.err = syscall.Msghdr{}, 0, 0, 0
	vectors.Put(v)
	if err != nil {
		return int64(n), err
	}
	if n == 0 && unsupported(errno) {
		return bufs.WriteTo(s.tcp)
	}
	if errno != 0 {
		return int64(n), s.opError("write", "sendmsg", errno)
	}
	if n != total {
		return int64(n), io.ErrShortWrite
	}
	return int64(n), nil
}

func (s *stream) opError(op, call string, err error) error {
	return &net.OpError{Op: op, Net: "tcp", Source: s.tcp.LocalAddr(), Addr: s.tcp.RemoteAddr(), Err: os.NewSyscallError(call, err)}
}
