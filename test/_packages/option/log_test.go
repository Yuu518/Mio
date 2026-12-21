package option

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const logBase = "dns: {listener: {enabled: true}, servers: ['udp://127.0.0.1:53']}\n"

func TestLogConfig(t *testing.T) {
	dir := t.TempDir()
	c, err := Decode([]byte(logBase), dir)
	if err != nil || c.Log.Level != "info" || c.Log.Format != "text" || c.Log.Output != "stderr" || !c.Log.Rotation.Compress {
		t.Fatal(c.Log, err)
	}
	for _, level := range []string{"debug", "info", "warn", "error", "off"} {
		c, err = Decode([]byte(logBase+"log: {level: "+level+", output: stdout}"), dir)
		if err != nil || c.Log.Level != level || c.Log.Output != "stdout" || c.Log.File() {
			t.Fatal(level, c.Log, err)
		}
	}
	for _, invalid := range []string{
		"level: warning", "level: trace", "format: test", "output: ''", "output: state.db", "output: logs/../state.db",
		"time-zone: '+2400'", "time-zone: '-0060'", "time-zone: invalid",
		"rotation: {max-size: 0MiB}", "rotation: {interval: 24h}", "rotation: {compress: false}", "rotation: {max-age: -1h}",
		"rotation: {max-backups: 0}", "rotation: {unknown: true}", "log_destinations: false", "access: true", "access: full", "access: off", "access: basic", "access: with-destination", "log-destinations: true",
	} {
		if _, err := Decode([]byte(logBase+"log: {"+invalid+"}"), dir); err == nil {
			t.Errorf("accepted %s", invalid)
		}
	}
}

func TestLogPaths(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "conf")
	if err := os.Mkdir(conf, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(conf, "config.yaml")
	write := func(output string) {
		t.Helper()
		body := logBase + `log:
  level: debug
  time-zone: "+0800"
  format: json
  output: '` + output + `'
  rotation: {max-size: 4MiB, max-age: 168h, max-backups: 4}
`
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("logs/mio.log")
	c, err := LoadWithDirs("conf/config.yaml", dir, "data")
	if err != nil || c.Log.Output != filepath.Join(dir, "logs", "mio.log") || c.Log.Format != "json" || c.Log.TimeZone != "+0800" {
		t.Fatal(c.Log, err)
	}
	if c.Log.Rotation != (Rotation{MaxSize: 4 << 20, MaxAge: 168 * time.Hour, MaxBackups: 4, Interval: 24 * time.Hour, Compress: true}) {
		t.Fatal(c.Log.Rotation)
	}
	c, err = Load(path)
	if err != nil || c.Log.Output != filepath.Join(conf, "logs", "mio.log") {
		t.Fatal(c.Log, err)
	}
	absolute := filepath.Join(dir, "absolute.log")
	write(absolute)
	c, err = Load(path)
	if err != nil || c.Log.Output != absolute {
		t.Fatal(c.Log, err)
	}
	for _, collision := range []string{path, "conf/config.yaml", "data/state.db"} {
		write(collision)
		if _, err := LoadWithDirs(path, dir, "data"); err == nil || !strings.Contains(err.Error(), "log.output") {
			t.Fatal(collision, err)
		}
	}
}
