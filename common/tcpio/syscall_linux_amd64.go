package tcpio

import "syscall"

func init() {
	enable(syscall.SYS_RECVFROM, syscall.SYS_SENDTO, syscall.SYS_SENDMSG)
}
