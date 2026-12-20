package relay

import (
	"context"
	"io"
	"net"
	"syscall"
)

func init() {
	spliceTCP = splice
}

func splice(ctx context.Context, src, dst *net.TCPConn, d direction) (bool, error) {
	reader, err := src.SyscallConn()
	if err != nil {
		return false, nil
	}
	writer, err := dst.SyscallConn()
	if err != nil {
		return false, nil
	}
	var pipe [2]int
	if syscall.Pipe2(pipe[:], syscall.O_CLOEXEC|syscall.O_NONBLOCK) != nil {
		return false, nil
	}
	defer syscall.Close(pipe[0])
	defer syscall.Close(pipe[1])
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(pipe[0]), syscall.F_SETPIPE_SZ, Bulk); errno != 0 {
		return false, nil
	}
	const nonblock = 2
	var pending int
	var opErr error
	read := func(fd uintptr) bool {
		for {
			n, e := syscall.Splice(int(fd), nil, pipe[1], nil, Bulk, nonblock)
			if e == syscall.EINTR {
				continue
			}
			pending, opErr = int(n), e
			return e != syscall.EAGAIN
		}
	}
	write := func(fd uintptr) bool {
		for pending > 0 {
			n, e := syscall.Splice(pipe[0], nil, int(fd), nil, pending, nonblock)
			switch e {
			case syscall.EINTR:
				continue
			case syscall.EAGAIN:
				return false
			case nil:
				if n == 0 {
					opErr = io.ErrShortWrite
					return true
				}
				pending -= int(n)
				d.sent(int(n))
			default:
				opErr = e
				return true
			}
		}
		return true
	}
	for {
		if err = reader.Read(read); err != nil {
			return true, err
		}
		switch opErr {
		case syscall.EINVAL, syscall.ENOSYS, syscall.EPERM:
			return false, nil
		case nil:
		default:
			return true, opErr
		}
		if pending == 0 {
			return true, nil
		}
		if err = d.received(ctx, pending); err != nil {
			return true, err
		}
		if err = writer.Write(write); err != nil {
			return true, err
		}
		if opErr != nil {
			return true, opErr
		}
	}
}
