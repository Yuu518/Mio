package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Log struct {
	Level    string   `yaml:"level"`
	Format   string   `yaml:"format"`
	TimeZone string   `yaml:"time-zone"`
	Output   string   `yaml:"output"`
	Rotation Rotation `yaml:"rotation"`
}

type Rotation struct {
	MaxSize    Size          `yaml:"max-size"`
	Interval   time.Duration `yaml:"interval"`
	MaxBackups int           `yaml:"max-backups"`
	MaxAge     time.Duration `yaml:"max-age"`
	Compress   bool          `yaml:"compress"`
}

func defaultLog() Log {
	return Log{
		Level: "info", Format: "text", Output: "stderr",
		Rotation: Rotation{
			MaxSize: 16 << 20, Interval: 24 * time.Hour,
			MaxBackups: 14, MaxAge: 14 * 24 * time.Hour, Compress: true,
		},
	}
}

func (l Log) File() bool {
	return l.Output != "" && l.Output != "stderr" && l.Output != "stdout"
}

func (l Log) Location() (*time.Location, error) {
	if l.TimeZone == "" || l.TimeZone == "local" {
		return time.Local, nil
	}
	t, err := time.Parse("-0700", l.TimeZone)
	if err != nil || t.Format("-0700") != l.TimeZone || l.TimeZone[1:3] > "23" {
		return nil, errors.New("log.time-zone must be local or a quoted UTC offset such as +0800")
	}
	_, offset := t.Zone()
	return time.FixedZone(l.TimeZone, offset), nil
}

func sameFile(a, b string) bool {
	x, err := filepath.Abs(a)
	y, e := filepath.Abs(b)
	if err == nil && e == nil && x == y {
		return true
	}
	first, err := os.Stat(a)
	second, e := os.Stat(b)
	return err == nil && e == nil && os.SameFile(first, second)
}

func (l *Log) validate(dir, state string) error {
	switch l.Level {
	case "debug", "info", "warn", "error", "off":
	default:
		return errors.New("log.level must be debug, info, warn, error or off")
	}
	if l.Format != "text" && l.Format != "json" {
		return errors.New("log.format must be text or json")
	}
	if _, err := l.Location(); err != nil {
		return err
	}
	if strings.TrimSpace(l.Output) == "" || strings.ContainsAny(l.Output, "\x00\r\n") {
		return errors.New("log.output must be stdout, stderr or a file path")
	}
	r := l.Rotation
	if r.MaxSize <= 0 || r.Interval < time.Second || r.MaxAge < time.Second || r.MaxBackups < 1 || r.MaxBackups > 10000 {
		return errors.New("log.rotation requires positive max-size, interval and max-age of at least 1s, and 1..10000 max-backups")
	}
	if l.File() {
		if !filepath.IsAbs(l.Output) {
			l.Output = filepath.Join(dir, l.Output)
		}
		if sameFile(l.Output, state) {
			return errors.New("log.output and state.path must be different files")
		}
	}
	return nil
}
