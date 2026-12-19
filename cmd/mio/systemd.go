package main

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"time"
)

var errSocket = errors.New("invalid systemd notification socket")

type supervisor struct {
	socket   string
	interval time.Duration
}

func systemd() (supervisor, error) {
	m := supervisor{socket: os.Getenv("NOTIFY_SOCKET")}
	if len(m.socket) < 2 || m.socket[0] != '/' && m.socket[0] != '@' {
		return m, errSocket
	}
	pid, usec := os.Getenv("WATCHDOG_PID"), os.Getenv("WATCHDOG_USEC")
	if usec == "" || pid != "" && pid != strconv.Itoa(os.Getpid()) {
		return m, nil
	}
	timeout, err := time.ParseDuration(usec + "us")
	if err != nil || timeout <= 0 {
		return m, errors.New("invalid systemd watchdog interval")
	}
	m.interval = timeout / 2
	return m, nil
}

func (m supervisor) send(message string) error {
	if m.socket == "" {
		return nil
	}
	c, err := net.DialTimeout("unixgram", m.socket, time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	_, err = io.WriteString(c, message)
	return err
}

type journalWriter struct{ out io.Writer }

func (w journalWriter) Write(data []byte) (int, error) {
	priority := "<6>"
	switch {
	case bytes.HasPrefix(data, []byte("ERROR ")), bytes.HasPrefix(data, []byte("level=ERROR ")), bytes.HasPrefix(data, []byte(`{"level":"ERROR"`)):
		priority = "<3>"
	case bytes.HasPrefix(data, []byte("WARN ")), bytes.HasPrefix(data, []byte("level=WARN ")), bytes.HasPrefix(data, []byte(`{"level":"WARN"`)):
		priority = "<4>"
	case bytes.HasPrefix(data, []byte("DEBUG ")), bytes.HasPrefix(data, []byte("level=DEBUG ")), bytes.HasPrefix(data, []byte(`{"level":"DEBUG"`)):
		priority = "<7>"
	}
	n, err := w.out.Write(append([]byte(priority), data...))
	return max(0, n-len(priority)), err
}

func journalLogging() {
	opts := &slog.HandlerOptions{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}
	slog.SetDefault(slog.New(slog.NewTextHandler(journalWriter{os.Stderr}, opts)))
}
