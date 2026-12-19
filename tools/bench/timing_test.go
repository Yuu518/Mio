package main

import (
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

const batchWidth = 100

type setupSpan struct {
	start, tcp, sent, end time.Time
}

type traceKey struct{}

type setupLog struct {
	mu      sync.Mutex
	samples []setupSpan
}

func (l *setupLog) add(start, end time.Time) {
	l.mu.Lock()
	if len(l.samples) < cap(l.samples) {
		l.samples = append(l.samples, setupSpan{start: start, end: end})
	}
	l.mu.Unlock()
}

func (l *setupLog) summary() *setupTiming {
	l.mu.Lock()
	defer l.mu.Unlock()
	return measureSetup(l.samples)
}

func measureSetup(spans []setupSpan) *setupTiming {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return timingSummary(spans, &m)
}

func percentile99(d []time.Duration) time.Duration {
	slices.Sort(d)
	return d[(len(d)*99+99)/100-1]
}

func timingSummary(spans []setupSpan, m *runtime.MemStats) *setupTiming {
	if len(spans) == 0 {
		return nil
	}
	r := &setupTiming{Count: len(spans)}
	start, end := spans[0].start, spans[0].end
	work := make([]time.Duration, len(spans))
	measure := func(list []setupSpan, fn func(setupSpan) time.Duration) float64 {
		for i, s := range list {
			work[i] = fn(s)
		}
		return float64(percentile99(work[:len(list)])) / 1e6
	}
	total := func(s setupSpan) time.Duration { return s.end.Sub(s.start) }
	for i, s := range spans {
		if s.start.Before(start) {
			start = s.start
		}
		if s.end.After(end) {
			end = s.end
		}
		work[i] = total(s)
	}
	tail := percentile99(work)
	r.P99MS = float64(tail) / 1e6
	if !spans[0].tcp.IsZero() {
		r.TCPMS = measure(spans, func(s setupSpan) time.Duration { return s.tcp.Sub(s.start) })
		r.WriteMS = measure(spans, func(s setupSpan) time.Duration { return s.sent.Sub(s.tcp) })
		r.ReplyMS = measure(spans, func(s setupSpan) time.Duration { return s.end.Sub(s.sent) })
		for batch := range slices.Chunk(spans, batchWidth) {
			r.BatchP99MS = append(r.BatchP99MS, measure(batch, total))
		}
	}
	first, last := uint64(start.UnixNano()), uint64(end.UnixNano())
	if m.NumGC > uint32(len(m.PauseEnd)) && m.PauseEnd[m.NumGC%uint32(len(m.PauseEnd))] > first {
		r.Truncated = true
	}
	for i, t := range m.PauseEnd {
		if t >= first && t <= last {
			pause := float64(m.PauseNs[i]) / 1e6
			r.GCMS += pause
			r.MaxCycleMS = max(r.MaxCycleMS, pause)
		}
	}
	for _, s := range spans {
		if total(s) < tail {
			continue
		}
		r.Tail++
		for _, t := range m.PauseEnd {
			if t >= uint64(s.start.UnixNano()) && t <= uint64(s.end.UnixNano()) {
				r.TailGC++
				break
			}
		}
	}
	return r
}

func TestSetupTiming(t *testing.T) {
	origin := time.Unix(123, 0)
	spans := make([]setupSpan, 200)
	for i := range spans {
		d := 4 * time.Millisecond
		if i < 3 {
			d = 52 * time.Millisecond
		}
		start := origin.Add(time.Duration(i/100) * time.Second)
		spans[i] = setupSpan{start, start.Add(time.Millisecond), start.Add(3 * time.Millisecond), start.Add(d)}
	}
	var m runtime.MemStats
	m.PauseEnd[0] = uint64(origin.Add(30 * time.Millisecond).UnixNano())
	m.PauseNs[0] = 2e6
	m.PauseEnd[1] = uint64(origin.Add(2 * time.Second).UnixNano())
	m.PauseNs[1] = 99e6
	s := timingSummary(spans, &m)
	if s.Count != 200 || s.P99MS != 52 || s.TCPMS != 1 || s.WriteMS != 2 || s.ReplyMS != 49 || s.Tail != 3 || s.TailGC != 3 || s.GCMS != 2 || s.MaxCycleMS != 2 || !slices.Equal(s.BatchP99MS, []float64{52, 4}) {
		t.Fatal(s)
	}
	if timingSummary(nil, &m) != nil {
		t.Fatal("empty report")
	}
}
