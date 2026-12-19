package logging

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const timestampLayout = "2006-01-02 15:04:05.000 -0700"

type textSink struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	out  io.Writer
	zone *time.Location
}

type textHandler struct {
	slog.Handler
	sink  *textSink
	bound bool
}

func newTextHandler(out io.Writer, zone *time.Location, opts *slog.HandlerOptions) textHandler {
	s := &textSink{out: out, zone: zone}
	opts.ReplaceAttr = func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && (a.Key == slog.LevelKey || a.Key == slog.MessageKey) {
			return slog.Attr{}
		}
		return a
	}
	return textHandler{Handler: slog.NewTextHandler(&s.buf, opts), sink: s}
}

func (h textHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.Handler = h.Handler.WithAttrs(attrs)
	h.bound = h.bound || len(attrs) != 0
	return h
}

func (h textHandler) WithGroup(name string) slog.Handler {
	h.Handler = h.Handler.WithGroup(name)
	return h
}

func (h textHandler) Handle(ctx context.Context, r slog.Record) error {
	s := h.sink
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.Reset()
	if s.zone != nil && !r.Time.IsZero() {
		s.buf.Write(r.Time.In(s.zone).AppendFormat(s.buf.AvailableBuffer(), timestampLayout))
		s.buf.WriteByte(' ')
	}
	s.buf.WriteString(r.Level.String())
	s.buf.WriteByte(' ')
	if !h.bound {
		r = formatEvent(r)
	}
	if strings.IndexFunc(r.Message, unicode.IsControl) >= 0 {
		s.buf.Write(strconv.AppendQuote(s.buf.AvailableBuffer(), r.Message))
	} else {
		s.buf.WriteString(r.Message)
	}
	if h.bound || r.NumAttrs() != 0 {
		s.buf.WriteByte(' ')
		r.Time = time.Time{}
		if err := h.Handler.Handle(ctx, r); err != nil {
			return err
		}
	} else {
		s.buf.WriteByte('\n')
	}
	_, err := s.buf.WriteTo(s.out)
	if s.buf.Cap() > 64<<10 {
		s.buf = bytes.Buffer{}
	}
	return err
}
