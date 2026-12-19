package logging

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"mio/config"
)

type Logger struct {
	*slog.Logger
	queue *queue
}

type event struct {
	handler slog.Handler
	record  slog.Record
}

type queue struct {
	mu      sync.RWMutex
	events  chan event
	dropped [4]atomic.Uint64
	level   slog.LevelVar
	cfg     config.Log
	file    atomic.Pointer[logFile]
	done    chan struct{}
	closed  bool
	err     error
}

type async struct {
	slog.Handler
	q *queue
}

func (a async) Handle(_ context.Context, r slog.Record) error {
	a.q.mu.RLock()
	defer a.q.mu.RUnlock()
	level := a.q.level.Level()
	if a.q.closed || r.Level < level {
		return nil
	}
	if level == slog.LevelWarn && r.Message == "connection.failed" {
		safe := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
		r.Attrs(func(a slog.Attr) bool {
			switch a.Key {
			case "id", "session", "inbound", "network", "elapsed_ms", "attempts", "stage", "reason", "rejected":
				safe.AddAttrs(a)
			}
			return true
		})
		r = safe
	}
	if r.Level == slog.LevelDebug && len(a.q.events) >= cap(a.q.events)*3/4 {
		a.q.drop(r.Level)
		return nil
	}
	select {
	case a.q.events <- event{a.Handler, r.Clone()}:
	default:
		a.q.drop(r.Level)
	}
	return nil
}

func (a async) WithAttrs(attrs []slog.Attr) slog.Handler {
	return async{a.Handler.WithAttrs(attrs), a.q}
}

func (a async) WithGroup(name string) slog.Handler {
	return async{a.Handler.WithGroup(name), a.q}
}

func (q *queue) drop(level slog.Level) {
	q.dropped[max(0, min(3, int(level-slog.LevelDebug)/4))].Add(1)
}

func (q *queue) Write(p []byte) (int, error) {
	return q.file.Load().Write(p)
}

func PrepareLevel(handler slog.Handler, name string) (func(), error) {
	level := slog.LevelInfo
	switch name {
	case "off":
		level = slog.LevelError + 1
	case "error":
		level = slog.LevelError
	case "warn":
		level = slog.LevelWarn
	case "info":
	case "debug":
		level = slog.LevelDebug
	default:
		return nil, errors.New("invalid log.level")
	}
	a, ok := handler.(async)
	if !ok {
		return func() {}, nil
	}
	q := a.q
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return nil, io.ErrClosedPipe
	}
	if q.cfg.File() && name != "off" && q.file.Load() == nil {
		f, err := openFile(q.cfg.Output, q.cfg.Rotation)
		if err != nil {
			return nil, err
		}
		q.file.Store(f)
	}
	return func() { q.level.Set(level) }, nil
}

func Open(cfg config.Log, console io.Writer, journal bool) (*Logger, error) {
	q := &queue{cfg: cfg, events: make(chan event, 2048), done: make(chan struct{})}
	opts := &slog.HandlerOptions{Level: &q.level}
	zone, err := cfg.Location()
	if err != nil {
		return nil, err
	}
	if cfg.File() {
		console = q
	} else if journal {
		zone = nil
	}
	var handler slog.Handler
	if cfg.Format == "json" {
		opts.ReplaceAttr = func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
				if zone == nil {
					return slog.Attr{}
				}
				return slog.String(a.Key, a.Value.Time().In(zone).Format("2006-01-02T15:04:05.000Z07:00"))
			}
			return a
		}
		handler = slog.NewJSONHandler(console, opts)
	} else {
		handler = newTextHandler(console, zone, opts)
	}

	h := async{handler, q}
	apply, err := PrepareLevel(h, cfg.Level)
	if err != nil {
		return nil, err
	}
	apply()
	go q.run(handler)
	return &Logger{Logger: slog.New(h), queue: q}, nil
}

func (q *queue) run(handler slog.Handler) {
	defer close(q.done)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var nextWarning time.Time
	failure := func(err error) {
		if err == nil || !handler.Enabled(context.Background(), slog.LevelError) || time.Now().Before(nextWarning) {
			return
		}
		nextWarning = time.Now().Add(5 * time.Second)
		if q.cfg.File() {
			io.WriteString(os.Stderr, "ERROR [log] write failed reason="+Reason(err)+"\n")
		}
	}
	report := func() {
		if file := q.file.Load(); file != nil {
			if n := file.archiveErrors.Swap(0); n != 0 {
				slog.New(handler).Warn("log archive maintenance failed", "count", n)
			}
		}
		for i := range q.dropped {
			n := q.dropped[i].Swap(0)
			if n == 0 || !handler.Enabled(context.Background(), slog.LevelWarn) {
				continue
			}
			r := slog.NewRecord(time.Now(), slog.LevelWarn, "log records dropped", 0)
			r.AddAttrs(slog.String("severity", (slog.LevelDebug+slog.Level(4*i)).String()), slog.Uint64("count", n))
			if err := handler.Handle(context.Background(), r); err != nil {
				q.dropped[i].Add(n)
				failure(err)
			}
		}
	}
	for {
		select {
		case e, ok := <-q.events:
			if !ok {
				report()
				if file := q.file.Load(); file != nil {
					q.err = file.Close()
					failure(q.err)
				}
				return
			}
			if err := e.handler.Handle(context.Background(), e.record); err != nil {
				failure(err)
				q.drop(e.record.Level)
			}
		case now := <-ticker.C:
			if file := q.file.Load(); file != nil {
				if err := file.tick(now); err != nil {
					failure(err)
					continue
				}
			}
			report()
		}
	}
}

func (l *Logger) Close() error {
	q := l.queue
	if q == nil {
		return nil
	}
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.events)
	}
	q.mu.Unlock()
	<-q.done
	return q.err
}
