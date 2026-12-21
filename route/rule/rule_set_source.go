package rule

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mio/common/kv"
	logging "mio/log"
	"mio/option"
)

const maxRuleBytes = 8 << 20

type source struct {
	cfg     option.RuleSet
	id      [32]byte
	current atomic.Pointer[index]
	last    snapshot
	file    os.FileInfo
	checked time.Time
	client  *http.Client
}

func (t *Table) sourcesFor(c option.Options) (map[string]*source, error) {
	refs := map[string]bool{}
	for _, r := range c.Route.Rules {
		for _, name := range r.Sets {
			refs[name] = true
		}
	}
	names := make(map[string]*source)
	shared := make(map[[32]byte]*source)
	for _, s := range c.Route.Sets {
		if _, exists := names[s.Name]; exists || strings.TrimSpace(s.Name) == "" {
			return nil, errors.New("invalid or duplicate rule set name")
		}
		names[s.Name] = nil
		switch s.Format {
		case "domain", "domain-suffix", "ip-cidr", "yaml":
		default:
			return nil, fmt.Errorf("unknown format for rule set %s", s.Name)
		}
		switch s.Type {
		case "local":
			if s.Path == "" || s.URL != "" || s.Interval != 0 {
				return nil, fmt.Errorf("invalid local rule set %s", s.Name)
			}
		case "remote":
			u, err := url.Parse(s.URL)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || s.Path != "" || s.Interval < time.Second {
				return nil, fmt.Errorf("invalid remote rule set %s", s.Name)
			}
		default:
			return nil, fmt.Errorf("unknown source type for rule set %s", s.Name)
		}
		if !refs[s.Name] {
			continue
		}
		id := sha256.Sum256([]byte(s.Type + "\x00" + s.Format + "\x00" + s.Path + "\x00" + s.URL))
		if existing := shared[id]; existing != nil {
			existing.cfg.Interval = min(existing.cfg.Interval, s.Interval)
			names[s.Name] = existing
			continue
		}
		src := &source{cfg: s, id: id}
		if s.Type == "local" {
			if err := src.loadLocal(); err != nil {
				return nil, fmt.Errorf("rule set %s: %w", s.Name, err)
			}
		} else {
			src.client = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		}
		names[s.Name], shared[id] = src, src
		t.sources = append(t.sources, src)
	}
	for name := range refs {
		if names[name] == nil {
			return nil, fmt.Errorf("unknown rule set %q", name)
		}
	}
	return names, nil
}

func (s *source) loadLocal() error {
	info, err := os.Stat(s.cfg.Path)
	if err != nil {
		return err
	}
	if info.Size() > 64<<10 && s.file != nil && os.SameFile(info, s.file) && info.ModTime() == s.file.ModTime() && info.Size() == s.file.Size() && time.Since(s.checked) < time.Minute {
		return nil
	}
	data, err := option.ReadFile(s.cfg.Path, maxRuleBytes)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	if s.last.Digest != digest {
		next, err := parseSet(s.cfg.Format, data)
		if err != nil {
			return err
		}
		s.current.Store(next)
		s.last.Digest = digest
	}
	s.file = info
	s.checked = time.Now()
	return nil
}

func (s *source) fetch(ctx context.Context, db *kv.DB) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.URL, nil)
	if err != nil {
		return errors.New("invalid rule set URL")
	}
	if s.last.ETag != "" {
		req.Header.Set("If-None-Match", s.last.ETag)
	}
	if s.last.Modified != "" {
		req.Header.Set("If-Modified-Since", s.last.Modified)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return errors.New("rule set download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && s.current.Load() != nil {
		s.last.Updated = time.Now()
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("rule set server returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRuleBytes+1))
	if err != nil || len(data) > maxRuleBytes {
		return errors.New("invalid rule set body or size exceeds 8 MiB")
	}
	saved := snapshot{Updated: time.Now(), Size: len(data), Digest: sha256.Sum256(data), ETag: resp.Header.Get("ETag"), Modified: resp.Header.Get("Last-Modified")}
	var next *index
	if saved.Digest != s.last.Digest {
		next, err = parseSet(s.cfg.Format, data)
		if err != nil {
			return err
		}
	} else if saved.ETag == s.last.ETag && saved.Modified == s.last.Modified {
		s.last.Updated = saved.Updated
		return nil
	}
	if err = s.save(ctx, db, saved, data); err != nil {
		return err
	}
	s.last = saved
	if next != nil {
		s.current.Store(next)
	}
	return nil
}

func (t *Table) Prepare(ctx context.Context, db *kv.DB) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for _, s := range t.sources {
		if s.cfg.Type == "remote" && !s.restore(db) {
			if err := s.fetch(ctx, db); err != nil {
				return fmt.Errorf("rule set %s: %w", s.cfg.Name, err)
			}
		}
	}
	return nil
}

func (t *Table) Watch(ctx context.Context, db *kv.DB) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 2)
	for _, s := range t.sources {
		wg.Go(func() { s.watch(ctx, db, slots) })
	}
	wg.Wait()
}

func (s *source) watch(ctx context.Context, db *kv.DB, slots chan struct{}) {
	delay := 2 * time.Second
	if s.cfg.Type == "remote" {
		delay = time.Until(s.last.Updated.Add(s.cfg.Interval))
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	var lastError string
	backoff := time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		var err error
		if s.cfg.Type == "local" {
			err = s.loadLocal()
		} else {
			select {
			case <-ctx.Done():
				return
			case slots <- struct{}{}:
			}
			err = s.fetch(ctx, db)
			<-slots
			delay = s.cfg.Interval
			if err != nil {
				delay = min(delay, backoff)
				backoff = min(2*backoff, 15*time.Minute)
			} else {
				backoff = time.Second
			}
		}
		if err != nil {
			if ctx.Err() == nil && lastError != err.Error() {
				lastError = err.Error()
				slog.Warn("rule set update failed", "name", s.cfg.Name, "reason", logging.Reason(err))
			}
		} else {
			lastError = ""
		}
		timer.Reset(delay)
	}
}
