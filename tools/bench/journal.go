package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

type journal struct {
	dir             string
	events, results *os.File
	mu              sync.Mutex
	csv             *csv.Writer
	rows            []row
}

type row struct {
	Stage  stage
	Result result
	Ledger usage
	Status string
	Detail string
}

type checkpointRuns struct {
	deferred []float64
	normal   []float64
}

type comparison struct {
	Deferred, Normal, Loss float64
}

func (c *checkpointRuns) add(name, status string, speed float64) {
	if status != "OK" || speed <= 0 {
		return
	}
	switch {
	case strings.HasPrefix(name, "db-deferred-"):
		c.deferred = append(c.deferred, speed)
	case strings.HasPrefix(name, "db-default-"):
		c.normal = append(c.normal, speed)
	}
}

func (c checkpointRuns) compare() *comparison {
	if len(c.deferred) != 3 || len(c.normal) != 3 {
		return nil
	}
	slices.Sort(c.deferred)
	slices.Sort(c.normal)
	return &comparison{c.deferred[1], c.normal[1], (1 - c.normal[1]/c.deferred[1]) * 100}
}

func openJournal(dir string) (*journal, error) {
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	j := &journal{dir: dir}
	var err error
	j.events, err = os.OpenFile(filepath.Join(dir, "events.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	j.results, err = os.OpenFile(filepath.Join(dir, "summary.csv"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		j.events.Close()
		return nil, err
	}
	j.csv = csv.NewWriter(j.results)
	err = j.write([]string{"stage", "protocol", "direction", "gomaxprocs", "established", "duration_s", "gbps", "setup_p99_ms", "udp_sent", "udp_received", "ledger_up", "ledger_down", "status", "detail"})
	if err != nil {
		j.close()
		return nil, err
	}
	return j, nil
}

func (j *journal) record(role string, m message) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	m.Cert = nil
	if err := json.NewEncoder(j.events).Encode(struct {
		Time time.Time
		Role string
		message
	}{time.Now().UTC(), role, m}); err != nil {
		return err
	}
	return j.events.Sync()
}

func (j *journal) close() error { return errors.Join(j.events.Close(), j.results.Close()) }

func (j *journal) write(fields []string) error {
	if err := j.csv.Write(fields); err != nil {
		return err
	}
	j.csv.Flush()
	return errors.Join(j.csv.Error(), j.results.Sync())
}

func (j *journal) add(r row) error {
	p, v := r.Stage, r.Result
	j.rows = append(j.rows, r)
	fmt.Printf("%-22s  %-5s %7.3f Gbps  %4d conns  %s\n", p.Name, r.Status, v.Gbps, v.Connected, r.Detail)
	return j.write([]string{p.Name, p.Protocol, p.Direction, fmt.Sprint(p.Procs), fmt.Sprint(v.Connected), fmt.Sprintf("%.3f", v.Seconds), fmt.Sprintf("%.5f", v.Gbps), fmt.Sprintf("%.3f", v.P99MS), fmt.Sprint(v.Sent), fmt.Sprint(v.Received), fmt.Sprint(r.Ledger.Up), fmt.Sprint(r.Ledger.Down), r.Status, r.Detail})
}

func (j *journal) report(smoke bool, runErr error) error {
	var text strings.Builder
	text.WriteString("# Mio 双机压测\n\n")
	if smoke {
		text.WriteString("这是短时回环演练，不能作为万兆测试结果。\n\n")
	}
	if runErr != nil {
		fmt.Fprintf(&text, "执行异常或有未通过项目，已保留完成的记录。%v\n\n", runErr)
	}
	text.WriteString("吞吐按有效载荷统计，连接耗时包括代理握手与首个目标应答。仅有一条连接时 P99 就是该次耗时。OK 表示本阶段执行和适用的核账检查通过。仅 TCP 传输和 UDP 回包阶段报告有效载荷速率。\n\n")
	text.WriteString("| 阶段 | 状态 | 连接 | Gbit/s | 建连 P99 (ms) | 备注 |\n|---|---|---:|---:|---:|---|\n")
	var runs checkpointRuns
	for _, r := range j.rows {
		p, v := r.Stage, r.Result
		fmt.Fprintf(&text, "| %s | %s | %d | %.3f | %.2f | %s |\n", p.Name, r.Status, v.Connected, v.Gbps, v.P99MS, strings.NewReplacer("|", "/", "\n", " ").Replace(r.Detail))
		runs.add(p.Name, r.Status, v.Gbps)
	}
	if db := runs.compare(); !smoke && db != nil {
		fmt.Fprintf(&text, "\n延后落盘中位数 %.3f Gbit/s，默认 5 秒落盘中位数 %.3f Gbit/s，吞吐降幅 %.2f%%。负值代表默认组测得更快，可能来自波动。\n", db.Deferred, db.Normal, db.Loss)
		if db.Loss >= 1 {
			text.WriteString("\n达到 1% 排查阈值，需要复测并核对 CPU、重传和磁盘写入。\n")
		}
	}
	return os.WriteFile(filepath.Join(j.dir, "report.md"), []byte(text.String()), 0600)
}
