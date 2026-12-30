package listener

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"
)

func ListenUnix(ctx context.Context, path string) (net.Listener, error) {
	var config net.ListenConfig
	ln, err := config.Listen(ctx, "unix", path)
	if err == nil || !socketError(err, syscall.EADDRINUSE, 10048) {
		return ln, err
	}
	info, statErr := os.Lstat(path)
	if statErr != nil || info.Mode().Type() != os.ModeSocket || !staleUnixSocket(ctx, path) {
		return nil, err
	}
	current, statErr := os.Lstat(path)
	if statErr != nil || current.Mode().Type() != os.ModeSocket || !os.SameFile(info, current) || !info.ModTime().Equal(current.ModTime()) {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil {
		return nil, err
	}
	return config.Listen(ctx, "unix", path)
}

func staleUnixSocket(ctx context.Context, path string) bool {
	network := "unix"
	if runtime.GOOS == "linux" {
		network = "unixgram"
	}
	dialer := net.Dialer{Timeout: 250 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, network, path)
	if err == nil {
		conn.Close()
		return false
	}
	return socketError(err, syscall.ECONNREFUSED, 10061)
}

func socketError(err error, unix, windows syscall.Errno) bool {
	return errors.Is(err, unix) || runtime.GOOS == "windows" && errors.Is(err, windows)
}
