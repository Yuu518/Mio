package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type interval struct {
	Allocated                                                            float64
	Time                                                                 time.Time
	CPU, RSS, Heap, FD, Goroutines, Retrans, Drops, Written, GC, Seconds float64
}

type stats struct {
	AllocRate                                                                           float64
	CPUChart, RSSChart                                                                  string
	Samples                                                                             int
	MeanCPU, PeakCPU, Cores, MaxRSS, MaxHeap, MaxFD, MaxGo, Retrans, Drops, Written, GC float64
}

type measurement struct {
	ID, Proto, Direction, Status, Detail string
	Speed, P99, Seconds                  float64
	Connections                          int
	A, B                                 stats
	Closed                               *interval
	Client, Server                       *setupTiming
}

type view struct {
	Rows     []measurement
	Pairs    []pair
	Holds    []measurement
	DB       *comparison
	Smoke    bool
	Complete bool
	Run      string
}

type pair struct {
	Name     string
	Up, Down float64
}

func summarize(points []interval) stats {
	var r stats
	r.Samples = len(points)
	if len(points) == 0 {
		return r
	}
	for _, p := range points {
		r.MeanCPU += p.CPU
		r.PeakCPU = max(r.PeakCPU, p.CPU)
		r.MaxRSS = max(r.MaxRSS, p.RSS)
		r.MaxHeap = max(r.MaxHeap, p.Heap)
		r.MaxFD = max(r.MaxFD, p.FD)
		r.MaxGo = max(r.MaxGo, p.Goroutines)
	}
	r.MeanCPU /= float64(len(points))
	if len(points) > 1 {
		var cpu, rss strings.Builder
		for i, p := range points {
			x := 100 * float64(i) / float64(len(points)-1)
			fmt.Fprintf(&cpu, "%.1f,%.1f ", x, 23-22*p.CPU/100)
			fmt.Fprintf(&rss, "%.1f,%.1f ", x, 23-22*p.RSS/max(1, r.MaxRSS))
		}
		r.CPUChart, r.RSSChart = cpu.String(), rss.String()
	}
	first, last := points[0], points[len(points)-1]
	if elapsed := last.Time.Sub(first.Time).Seconds(); elapsed > 0 {
		r.Cores = max(0, last.Seconds-first.Seconds) / elapsed
		r.AllocRate = max(0, last.Allocated-first.Allocated) / elapsed
	}
	r.Retrans = max(0, last.Retrans-first.Retrans)
	r.Drops = max(0, last.Drops-first.Drops)
	r.Written = max(0, last.Written-first.Written)
	r.GC = max(0, last.GC-first.GC)
	return r
}

func readSamples(path string, timing map[string]*setupTiming) (map[string][]interval, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	series := map[string][]interval{}
	scan := bufio.NewScanner(file)
	scan.Buffer(make([]byte, 65536), 4<<20)
	for scan.Scan() {
		var e struct {
			Time             time.Time
			Role, Name, Kind string
			Values           map[string]any
			Result           *struct{ Setup *setupTiming }
		}
		if err := json.Unmarshal(scan.Bytes(), &e); err != nil {
			if !scan.Scan() {
				break
			}
			return nil, err
		}
		if timing != nil && e.Kind == "done" && e.Result != nil && e.Result.Setup != nil {
			timing[e.Role+"/"+e.Name] = e.Result.Setup
		}
		closed := e.Role == "B" && e.Kind == "done" && e.Values["heap"] != nil
		if e.Name == "" || e.Kind != "sample" && !closed {
			continue
		}
		v := func(k string) float64 { n, _ := e.Values[k].(float64); return n }
		p := interval{Time: e.Time, CPU: v("hostCPU"), RSS: v("rss") / (1 << 20), Heap: v("heap") / (1 << 20), FD: v("fd"), Goroutines: v("go"), Retrans: v("retrans"), Drops: v("rxDrops") + v("txDrops"), Written: v("written") / (1 << 20), GC: v("gc"), Seconds: v("cpuSeconds")}
		p.Allocated = v("allocated") / (1 << 20)
		key := e.Role + "/" + e.Name
		if closed {
			key = "closed/" + e.Name
		}
		series[key] = append(series[key], p)
	}
	return series, scan.Err()
}

func buildView(dir string) (view, error) {
	d := view{Run: filepath.Base(filepath.Clean(dir))}
	timing := map[string]*setupTiming{}
	series, err := readSamples(filepath.Join(dir, "events.jsonl"), timing)
	if err != nil {
		return d, err
	}
	f, err := os.Open(filepath.Join(dir, "summary.csv"))
	if err != nil {
		return d, err
	}
	defer f.Close()
	records, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return d, err
	}
	if len(records) == 0 || len(records[0]) != 14 || records[0][0] != "stage" {
		return d, errors.New("invalid summary")
	}
	indices := map[string]int{}
	var runs checkpointRuns
	for _, v := range records[1:] {
		row := measurement{ID: v[0], Proto: v[1], Direction: v[2], Status: v[12], Detail: v[13]}
		row.Connections, err = strconv.Atoi(v[4])
		if err != nil {
			return d, err
		}
		for col, field := range map[int]*float64{5: &row.Seconds, 6: &row.Speed, 7: &row.P99} {
			n, err := strconv.ParseFloat(v[col], 64)
			if err != nil || n < 0 || math.IsInf(n, 0) || math.IsNaN(n) {
				return d, fmt.Errorf("invalid value for %s", row.ID)
			}
			*field = n
		}
		row.A = summarize(series["A/"+row.ID])
		row.B = summarize(series["B/"+row.ID])
		if row.Direction == "hold" {
			row.Client, row.Server = timing["A/"+row.ID], timing["B/"+row.ID]
			if end := series["closed/"+row.ID]; len(end) > 0 {
				row.Closed = &end[len(end)-1]
			}
			d.Holds = append(d.Holds, row)
		}
		runs.add(row.ID, row.Status, row.Speed)
		d.Rows = append(d.Rows, row)
		if row.ID == "panel-recovery" {
			d.Complete = true
		}
		if row.ID == "direct-up" && row.Seconds > 0 && row.Seconds < 2 {
			d.Smoke = true
		}
		if row.Status != "OK" || row.Connections != users || row.ID != row.Proto+"-"+row.Direction || row.Direction != "up" && row.Direction != "down" {
			continue
		}
		index, ok := indices[row.Proto]
		if !ok {
			index = len(d.Pairs)
			indices[row.Proto] = index
			d.Pairs = append(d.Pairs, pair{Name: row.Proto})
		}
		if row.Direction == "up" {
			d.Pairs[index].Up = row.Speed
		} else {
			d.Pairs[index].Down = row.Speed
		}
	}
	if !d.Smoke {
		d.DB = runs.compare()
	}
	return d, nil
}

func render(kit, dir string) error {
	d, err := buildView(dir)
	if err != nil {
		return err
	}
	tpl, err := template.New("dashboard.html").Funcs(template.FuncMap{
		"bar":    func(n float64) float64 { return min(100, n*100/32) },
		"paired": func(v pair) bool { return v.Up >= 10 && v.Down >= 10 },
	}).ParseFiles(filepath.Join(kit, "dashboard.html"))
	if err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(dir, "index.html"))
	if err != nil {
		return err
	}
	return errors.Join(tpl.Execute(f, d), f.Close())
}
