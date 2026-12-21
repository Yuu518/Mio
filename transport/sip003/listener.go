package sip003

import (
	"context"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	logging "mio/log"
	"mio/option"
)

type listener struct {
	net.Listener
	public net.Addr
	cancel context.CancelFunc
	done   chan struct{}
}

func (l *listener) Addr() net.Addr { return l.public }

func (l *listener) Close() error {
	l.cancel()
	err := l.Listener.Close()
	<-l.done
	return err
}

func Listen(ctx context.Context, address string, p option.Plugin) (net.Listener, error) {
	public, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		return nil, err
	}
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	host, port, _ := net.SplitHostPort(address)
	_, inner, _ := net.SplitHostPort(local.Addr().String())
	args := make([]string, len(p.Args))
	expand := strings.NewReplacer("{listen}", address, "{target}", local.Addr().String())
	for i, a := range p.Args {
		args[i] = expand.Replace(a)
	}
	ctx, cancel := context.WithCancel(ctx)
	start := func() (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, p.Path, args...)
		cmd.WaitDelay = 2 * time.Second
		cmd.Env = append(os.Environ(), "SS_LOCAL_HOST=127.0.0.1", "SS_LOCAL_PORT="+inner, "SS_REMOTE_HOST="+host, "SS_REMOTE_PORT="+port, "SS_PLUGIN_OPTIONS="+p.Options)
		return cmd, cmd.Start()
	}
	cmd, err := start()
	if err != nil {
		cancel()
		local.Close()
		return nil, err
	}
	l := &listener{Listener: local, public: public, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(l.done)
		defer local.Close()
		delay := time.Second
		for {
			if err == nil {
				since := time.Now()
				err = cmd.Wait()
				if time.Since(since) > time.Minute {
					delay = time.Second
				}
			}
			if ctx.Err() != nil {
				return
			}
			slog.Warn("Shadowsocks plugin stopped", "plugin", p.Name, "retry", delay, "reason", logging.Reason(err))
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(2*delay, time.Minute)
			cmd, err = start()
		}
	}()
	return l, nil
}
