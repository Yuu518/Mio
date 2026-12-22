package main

import "syscall"

func init() {
	prepareDescriptors = func(connections int) {
		var limit syscall.Rlimit
		if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit) != nil {
			return
		}
		size := min(limit.Cur, 4096, 64+2*uint64(connections))
		if size <= 64 {
			return
		}
		fd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(syscall.Stdin), syscall.F_DUPFD_CLOEXEC, uintptr(size-1))
		if errno == 0 {
			syscall.Close(int(fd))
		}
	}
}
