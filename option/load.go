package option

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mio/common/yaml"
	"mio/constant"
)

func ReadFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, fmt.Errorf("%s must be a regular file of at most %d bytes", path, max)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if int64(len(data)) > max {
		return nil, errors.New("file exceeds size limit")
	}
	return data, err
}

func Load(path string) (Options, error) {
	return LoadWithStateDir(path, "")
}

func LoadWithStateDir(path, stateDir string) (Options, error) {
	return LoadWithDirs(path, "", stateDir)
}

func LoadWithDirs(path, workDir, stateDir string) (Options, error) {
	dir := filepath.Dir(path)
	if workDir != "" {
		if !filepath.IsAbs(workDir) {
			return Options{}, errors.New("working directory must be absolute")
		}
		dir = workDir
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, path)
		}
		if stateDir != "" && !filepath.IsAbs(stateDir) {
			stateDir = filepath.Join(dir, stateDir)
		}
	}
	raw, err := ReadFile(path, 8<<20)
	if err != nil {
		return Options{}, err
	}
	c, err := decode(raw, dir, stateDir, workDir != "")
	if err == nil && c.Log.File() && sameFile(c.Log.Output, path) {
		return c, errors.New("log.output cannot overwrite the configuration")
	}
	return c, err
}

func Decode(raw []byte, dir string) (Options, error) {
	return decode(raw, dir, "", false)
}

func decode(raw []byte, dir, stateDir string, relativePlugins bool) (Options, error) {
	var c Options
	file := fileConfig{Options: &c}
	c.Log = defaultLog()
	c.State.Path = "state.db"
	c.State.StoreDNS.Flush = 5 * time.Second
	c.State.StoreDNS.Pending = 8 << 20
	c.State.Checkpoint = 5 * time.Second
	c.Limits.Connections = 2000
	c.Limits.UDP = 2000
	c.Limits.UDPPerIP = 128
	c.Limits.Handshakes = 128
	c.Limits.Streams = 4000
	c.Limits.Users = 50000
	c.Limits.Buffers.TCP = 96 << 20
	c.Limits.Buffers.Idle = 16 << 20
	c.Limits.Buffers.Queue = 16 << 20
	c.Timeouts.Handshake = constant.HandshakeTimeout
	c.Timeouts.UDP = constant.UDPTimeout
	c.Timeouts.Idle = constant.IdleTimeout
	c.Timeouts.HalfClose = constant.HalfCloseTimeout
	c.Timeouts.Shutdown = constant.ShutdownTimeout
	c.Route.DialTimeout = constant.DialTimeout
	c.Route.Concurrent = true
	c.Route.Final = "direct"
	c.DNS.Timeout = constant.DNSTimeout
	c.DNS.Cache.Enabled = true
	c.DNS.Cache.NegativeTTL = 30 * time.Second
	cache := &c.DNS.Cache
	cache.MaxEntries = 65536
	cache.MaxMemory = 64 << 20
	cache.Prefetch.Ratio = 0.1
	cache.Prefetch.Jitter = 2 * time.Second
	cache.Prefetch.Retry = 30 * time.Second
	cache.Optimistic.MaxStale = 5 * time.Minute
	cache.Optimistic.Retry = 30 * time.Second
	c.DNS.Listener.Network = []string{constant.NetworkUDP, constant.NetworkTCP}
	c.DNS.Listener.Listen = "127.0.0.1:5354"
	if err := yaml.DecodeConfig(raw, &file); err != nil {
		return c, err
	}
	if c.State.Path == "" {
		return c, errors.New("state.path cannot be empty")
	}
	for i, server := range c.DNS.Servers {
		if err := server.Validate(); err != nil {
			return c, fmt.Errorf("dns.servers[%d]: %w", i, err)
		}
	}
	store := c.State.StoreDNS
	if store.Flush < time.Millisecond || store.Flush > 24*time.Hour {
		return c, errors.New("state.store-dns.flush-interval must be in range 1ms..24h")
	}
	if store.Pending < 1 || store.Pending > 1<<30 {
		return c, errors.New("state.store-dns.max-pending-bytes must be positive and at most 1GiB")
	}
	if store.Enabled && (!cache.Enabled || len(c.DNS.Servers) == 0) {
		return c, errors.New("state.store-dns requires dns.cache.enabled and dns.servers")
	}
	for _, limit := range []struct {
		name  string
		value int
	}{
		{"max-connections", c.Limits.Connections}, {"max-udp-sessions", c.Limits.UDP}, {"max-udp-sessions-per-ip", c.Limits.UDPPerIP},
		{"max-handshakes", c.Limits.Handshakes}, {"max-streams", c.Limits.Streams}, {"max-users-per-node", c.Limits.Users},
	} {
		if limit.value < 1 || limit.value > 1000000 {
			return c, fmt.Errorf("limits.%s: expected 1..1000000", limit.name)
		}
	}
	for _, timeout := range []struct {
		name  string
		value time.Duration
	}{
		{"state.traffic-checkpoint-interval", c.State.Checkpoint}, {"route.dial-timeout", c.Route.DialTimeout},
		{"timeouts.handshake", c.Timeouts.Handshake}, {"timeouts.tcp-idle", c.Timeouts.Idle}, {"timeouts.udp-idle", c.Timeouts.UDP},
		{"timeouts.half-close", c.Timeouts.HalfClose}, {"timeouts.shutdown", c.Timeouts.Shutdown}, {"dns.query-timeout", c.DNS.Timeout},
		{"dns.cache.prefetch.retry-interval", cache.Prefetch.Retry}, {"dns.cache.optimistic.max-stale", cache.Optimistic.MaxStale},
		{"dns.cache.optimistic.retry-interval", cache.Optimistic.Retry},
	} {
		if timeout.value < time.Millisecond || timeout.value > 24*time.Hour {
			return c, fmt.Errorf("%s: duration outside 1ms..24h", timeout.name)
		}
	}
	if c.Limits.Buffers.Queue < 65536 || c.Limits.Buffers.Queue > 1<<34 {
		return c, errors.New("limits.buffers.udp-queue: expected 64KiB..16GiB")
	}
	if cache.MaxEntries < 0 || cache.MaxMemory < 0 {
		return c, errors.New("dns.cache.max-entries and max-memory cannot be negative")
	}
	if c.DNS.Cache.NegativeTTL < 0 {
		return c, errors.New("dns.cache.negative-ttl-max cannot be negative")
	}
	if (cache.Prefetch.Enabled || cache.Optimistic.Enabled) && (!cache.Enabled || len(c.DNS.Servers) == 0) {
		return c, errors.New("advanced DNS caching requires dns.cache.enabled and dns.servers")
	}
	if math.IsNaN(cache.Prefetch.Ratio) || cache.Prefetch.Ratio <= 0 || cache.Prefetch.Ratio >= 1 {
		return c, errors.New("dns.cache.prefetch.remaining-ttl-ratio must be between 0 and 1")
	}
	if cache.Prefetch.Jitter < 0 || cache.Prefetch.Jitter > time.Hour {
		return c, errors.New("dns.cache.prefetch.jitter must be in range 0s..1h")
	}
	if c.DNS.Listener.Enabled {
		if _, err := netip.ParseAddrPort(c.DNS.Listener.Listen); err != nil {
			return c, fmt.Errorf("dns.listener.listen: %w", err)
		}
		seen := map[string]bool{}
		for _, n := range c.DNS.Listener.Network {
			if (n != constant.NetworkUDP && n != constant.NetworkTCP) || seen[n] {
				return c, errors.New("dns.listener.network: invalid or duplicate network")
			}
			seen[n] = true
		}
		if len(seen) == 0 || len(c.DNS.Servers) == 0 {
			return c, errors.New("DNS listener requires network and servers")
		}
	}
	resolve := func(path *string) {
		if *path != "" && !filepath.IsAbs(*path) {
			*path = filepath.Join(dir, *path)
		}
	}
	if stateDir == "" {
		resolve(&c.State.Path)
	} else {
		if !filepath.IsAbs(stateDir) {
			return c, errors.New("state directory must be absolute")
		}
		if !filepath.IsAbs(c.State.Path) {
			c.State.Path = filepath.Join(stateDir, c.State.Path)
		}
		rel, err := filepath.Rel(stateDir, c.State.Path)
		if err != nil || !filepath.IsLocal(rel) || rel == "." {
			return c, errors.New("state.path must name a file inside the state directory")
		}
		c.State.Path = filepath.Join(stateDir, rel)
		for path := c.State.Path; path != filepath.Clean(stateDir); path = filepath.Dir(path) {
			info, err := os.Lstat(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return c, err
			}
			if path == c.State.Path && !info.Mode().IsRegular() || path != c.State.Path && !info.IsDir() {
				return c, errors.New("state.path must be a regular file with no symbolic links")
			}
		}
	}
	if err := c.Log.validate(dir, c.State.Path); err != nil {
		return c, err
	}
	for i := range c.Route.Sets {
		set := &c.Route.Sets[i]
		resolve(&set.Path)
		if set.Type == "remote" && set.Interval == 0 {
			set.Interval = 24 * time.Hour
		}
	}
	names := map[string]bool{}
	addresses := map[string]bool{}
	sockets := map[string]bool{}
	socket := func(name, protocol string, path *string) error {
		if *path == "" {
			return nil
		}
		if err := ValidateUnixListener(protocol, ""); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		_, file := filepath.Split(*path)
		if strings.TrimSpace(file) == "" || file == "." || file == ".." || strings.ContainsAny(*path, "\x00\r\n") {
			return fmt.Errorf("%s: invalid listen-unix path", name)
		}
		resolve(path)
		full, err := filepath.Abs(*path)
		if err != nil || len(full) > 107 {
			return fmt.Errorf("%s: listen-unix requires a path of at most 107 bytes", name)
		}
		if sockets[full] || sameFile(full, c.State.Path) || c.Log.File() && sameFile(full, c.Log.Output) {
			return fmt.Errorf("%s: conflicting listen-unix path %q", name, full)
		}
		sockets[full] = true
		*path = full
		return nil
	}
	for i, options := range file.Inbounds {
		in, err := options.inbound()
		if err != nil {
			return c, fmt.Errorf("inbounds[%d].%w", i, err)
		}
		if in.Name == "" || strings.ContainsAny(in.Name, "/\x00:") || len(in.Name) > 128 || names[in.Name] {
			return c, fmt.Errorf("inbounds[%d].name: invalid or duplicate inbound name", i)
		}
		names[in.Name] = true
		if !in.Active() {
			c.Inbounds = append(c.Inbounds, in)
			continue
		}
		if err := socket(in.Name, in.Protocol, &in.ListenUnix); err != nil {
			return c, err
		}
		if in.Listen == "" && in.ListenUnix != "" {
			in.Listen, in.Unix = in.ListenUnix, true
		} else {
			if addresses[in.Listen] {
				return c, fmt.Errorf("inbounds[%d].listen: duplicate listen address", i)
			}
			addresses[in.Listen] = true
		}
		if relativePlugins && in.Plugin != nil {
			resolve(&in.Plugin.Path)
		}
		if err := in.Validate(); err != nil {
			return c, fmt.Errorf("inbounds[%d].%w", i, err)
		}
		resolve(&in.DecryptionFile)
		if in.Reality != nil {
			resolve(&in.Reality.KeyFile)
		}
		resolve(&in.PSK)
		resolve(&in.ObfsPassword)
		if len(in.Users) == 0 || len(in.Users) > c.Limits.Users {
			return c, fmt.Errorf("inbounds[%d].users: invalid user count", i)
		}
		for j := range in.Users {
			u := &in.Users[j]
			if err := u.validate(in.Protocol, in.Authentication); err != nil {
				if options.Users == nil {
					return c, fmt.Errorf("inbounds[%d].%w", i, err)
				}
				return c, fmt.Errorf("inbounds[%d].users[%d].%w", i, j, err)
			}
			resolve(&u.UUID)
			resolve(&u.Key)
			resolve(&u.PSK)
			resolve(&u.UserKey)
			resolve(&u.Username)
			resolve(&u.Password)
		}
		if in.TLS != nil {
			resolve(&in.TLS.CertFile)
			resolve(&in.TLS.KeyFile)
			resolve(&in.TLS.ECHFile)
		}
		resolve(&in.ServerKeyFile)
		c.Inbounds = append(c.Inbounds, in)
	}
	panels, err := expandPanels(file.Panels, names)
	if err != nil {
		return c, err
	}
	c.Panels = panels
	for i := range c.Panels {
		p := &c.Panels[i]
		resolve(&p.Snapshot.Key)
		if err := socket(p.Name, p.Protocol, &p.ListenUnix); err != nil {
			return c, err
		}
		resolve(&p.TokenFile)
		resolve(&p.UnixDir)
		if relativePlugins {
			for name, plugin := range p.Plugins {
				resolve(&plugin.Path)
				p.Plugins[name] = plugin
			}
		}
		if p.TLS != nil {
			resolve(&p.TLS.DNSToken)
			resolve(&p.TLS.CertFile)
			resolve(&p.TLS.KeyFile)
			resolve(&p.TLS.ECHFile)
		}
	}
	if len(addresses) == 0 && len(sockets) == 0 && !c.DNS.Listener.Enabled && len(c.Panels) == 0 {
		return c, errors.New("no active listeners")
	}
	return c, nil
}
