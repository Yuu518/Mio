package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"mio"
	"mio/include"
	logging "mio/log"
	"mio/option"
)

var prepareDescriptors func(int)

func run(ctx context.Context, c option.Options, monitor supervisor) (err error) {
	started := time.Now()
	if prepareDescriptors != nil {
		prepareDescriptors(c.Limits.Connections)
	}
	s, err := mio.StartContext(ctx, c, include.Lookup)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	if err = monitor.send("READY=1\nSTATUS=Mio local initialization complete"); err != nil {
		return err
	}
	defer func() {
		if e := monitor.send("STOPPING=1\nSTATUS=Closing sessions and saving state"); e != nil {
			slog.Warn("systemd shutdown notification failed", "reason", logging.Reason(e))
		}
	}()
	var heartbeat <-chan time.Time
	if monitor.interval > 0 {
		watch := time.NewTicker(monitor.interval)
		defer watch.Stop()
		heartbeat = watch.C
	}
	slog.Info("service.started", "duration_ms", time.Since(started).Milliseconds())
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-s.Errors():
			return e
		case <-heartbeat:
			if e := monitor.send("WATCHDOG=1"); e != nil {
				slog.Warn("systemd watchdog notification failed", "reason", logging.Reason(e))
			}
		}
	}
}
