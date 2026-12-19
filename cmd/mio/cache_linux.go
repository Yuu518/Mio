package main

import "syscall"

func init() {
	const write, search = 2, 1
	checkDirectoryAccess = func(dir string) error {
		return syscall.Access(dir, write|search)
	}
}
