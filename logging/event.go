package logging

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"mio/config"
)

type ID uint64
type idKey struct{}

var sequence atomic.Uint64

func NextID() ID             { return ID(sequence.Add(1)) }
func (id ID) String() string { return strconv.FormatUint(uint64(id), 10) }
func (id ID) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, idKey{}, id)
}
func FromContext(ctx context.Context) ID {
	id, _ := ctx.Value(idKey{}).(ID)
	return id
}

func DebugEnabled() bool { return slog.Default().Enabled(context.Background(), slog.LevelDebug) }

func (id ID) Debug(msg string, fields ...slog.Attr) {
	l := slog.Default()
	if !l.Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	if id != 0 {
		fields = append(fields, slog.String("id", id.String()))
	}
	l.LogAttrs(context.Background(), slog.LevelDebug, msg, fields...)
}

func Domain(name string) string {
	if !config.ValidDomain(name) {
		return "[invalid]"
	}
	return strings.TrimSuffix(name, ".")
}

type failure struct {
	code, message string
}

func (e *failure) Error() string { return e.message }

func NewError(code, message string) error { return &failure{code, message} }

func Reason(err error) string {
	if err == nil {
		return "eof"
	}
	var classified *failure
	var timeout net.Error
	var dns *net.DNSError
	switch {
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.As(err, &classified):
		return classified.code
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &dns) && dns.IsNotFound:
		return "no_records"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection_reset"
	case errors.Is(err, syscall.EADDRINUSE):
		return "address_in_use"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "address_unavailable"
	case errors.Is(err, syscall.ENETUNREACH):
		return "network_unreachable"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "host_unreachable"
	case errors.Is(err, syscall.ENOSPC):
		return "disk_full"
	case errors.Is(err, os.ErrPermission):
		return "permission_denied"
	case errors.Is(err, os.ErrNotExist):
		return "not_found"
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.ErrClosedPipe):
		return "closed"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected_eof"
	default:
		var code syscall.Errno
		if runtime.GOOS == "windows" && errors.As(err, &code) {
			switch code {
			case 10048:
				return "address_in_use"
			case 10049:
				return "address_unavailable"
			case 10051:
				return "network_unreachable"
			case 10054:
				return "connection_reset"
			case 10060:
				return "timeout"
			case 10061:
				return "connection_refused"
			case 10065:
				return "host_unreachable"
			}
		}
		return "unknown"
	}
}
