package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"
)

func evaluate(p stage, a, b message) row {
	r := row{Stage: p, Status: "OK"}
	if a.Result != nil {
		r.Result = *a.Result
	}
	if b.Result != nil {
		r.Ledger = b.Result.Traffic.sum()
	}
	switch {
	case a.Error != "" || b.Error != "":
		r.Status = "FAIL"
		r.Detail = strings.Join(strings.Fields(a.Error+" "+b.Error), " ")
	case a.Result == nil || b.Result == nil || r.Result.Connected != p.Connections:
		r.Status, r.Detail = "FAIL", "missing result or connections"
	case p.Direction == "udp":
		if r.Result.Sent == 0 || r.Result.Received > r.Result.Sent {
			r.Status, r.Detail = "FAIL", "invalid UDP counters"
			break
		}
		lost := r.Result.Sent - r.Result.Received
		r.Detail = fmt.Sprintf("loss %.3f%% (%d/%d)", float64(lost)*100/float64(r.Result.Sent), lost, r.Result.Sent)
		for i, t := range r.Result.Traffic {
			v := b.Result.Traffic[i]
			if t.Up < v.Up || v.Up < v.Down || v.Down < t.Down {
				r.Status = "FAIL"
				r.Detail += " inconsistent ledger"
				break
			}
		}
		if lost > 0 && r.Status == "OK" {
			r.Status = "WARN"
		}
	case accountingStage(p) && a.Result.Traffic != b.Result.Traffic:
		r.Status, r.Detail = "FAIL", "per-user accounting mismatch"
	case p.Direction != "hold" && r.Result.Gbps <= 0:
		r.Status, r.Detail = "FAIL", "no payload"
	}
	return r
}

func iperf(ctx context.Context, a, b *peer, j *journal) error {
	r := row{Stage: stage{Name: "iperf3-bidir"}, Status: "SKIP", Detail: "iperf3 not installed on both VMs, using direct TCP"}
	if a.ready["iperf3"] != true || b.ready["iperf3"] != true {
		return j.add(r)
	}
	if err := json.NewEncoder(b.input).Encode(command{Op: "iperf-server", Name: r.Stage.Name}); err != nil {
		return err
	}
	time.Sleep(time.Second)
	client, err := a.call(ctx, command{Op: "iperf-client", Name: r.Stage.Name}, 40*time.Second)
	if err != nil {
		return err
	}
	server, err := b.receive(ctx, r.Stage.Name, 40*time.Second)
	if err != nil {
		return err
	}
	r.Status, r.Detail = "OK", "see events.jsonl"
	if client.Error != "" || server.Error != "" {
		r.Status = "WARN"
		r.Detail = client.Error + " " + server.Error
	}
	return j.add(r)
}

func run(ctx context.Context, kit, id, client, server string, s settings, j *journal) error {
	a, err := startPeer(ctx, "A", client, kit, id, s, j)
	if err != nil {
		return err
	}
	defer a.close()
	b, err := startPeer(ctx, "B", server, kit, id, s, j)
	if err != nil {
		return err
	}
	defer b.close()
	if !s.Smoke {
		if err := iperf(ctx, a, b, j); err != nil {
			return err
		}
	}
	failures := 0
	for _, p := range plan(s.Smoke) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if n, ok := b.ready["cpus"].(float64); ok && p.Procs > int(n) {
			if err = j.add(row{Stage: p, Status: "SKIP", Detail: "insufficient server CPUs"}); err != nil {
				return err
			}
			continue
		}
		fmt.Println("Starting", p.Name)
		ready, err := b.call(ctx, command{Op: "start", Name: p.Name}, 25*time.Second)
		if err != nil {
			return err
		}
		var r row
		if ready.Error != "" {
			r = row{Stage: p, Status: "FAIL", Detail: ready.Error}
		} else {
			load, err := a.call(ctx, command{Op: "load", Name: p.Name, Cert: ready.Cert}, p.Duration+85*time.Second)
			if err != nil {
				return err
			}
			closed, err := b.call(ctx, command{Op: "stop", Name: p.Name}, 30*time.Second)
			if err != nil {
				return err
			}
			r = evaluate(p, load, closed)
		}
		if err = j.add(r); err != nil {
			return err
		}
		if r.Status == "FAIL" {
			failures++
			if p.Protocol == "direct" || p.Protocol == "relay" {
				return fmt.Errorf("%s failed, check private TCP connectivity: %s", p.Name, r.Detail)
			}
		}
	}
	panel, err := b.call(ctx, command{Op: "panel", Name: "panel-recovery"}, 75*time.Second)
	if err != nil {
		return err
	}
	r := row{Stage: stage{Name: "panel-recovery"}, Status: "OK", Detail: "simulated XBoard + repeated shutdown"}
	if panel.Error != "" {
		failures++
		r.Status = "FAIL"
		r.Detail = panel.Error
	}
	if err = j.add(r); err != nil {
		return err
	}
	if failures > 0 {
		return fmt.Errorf("%d failed stages", failures)
	}
	return nil
}

func execute() (err error) {
	var s settings
	var client, server, out, a, b string
	flag.StringVar(&client, "client", "", "client SSH alias")
	flag.StringVar(&server, "server", "", "Mio SSH alias")
	flag.StringVar(&a, "client-ip", "", "client private IPv4")
	flag.StringVar(&b, "server-ip", "", "Mio private IPv4")
	flag.StringVar(&out, "out", "", "local results directory")
	flag.BoolVar(&s.Smoke, "smoke", false, "loopback rehearsal")
	preview := flag.Bool("plan", false, "print plan")
	report := flag.String("report", "", "regenerate the offline report for an existing results directory")
	flag.Parse()
	if *report != "" {
		exe, e := os.Executable()
		if e != nil {
			return e
		}
		return render(filepath.Dir(exe), *report)
	}
	if *preview {
		var elapsed time.Duration
		for _, p := range plan(s.Smoke) {
			elapsed += p.Duration
			fmt.Printf("%-20s %4d   %s\n", p.Name, p.Connections, p.Duration)
		}
		fmt.Println("Payload time", elapsed)
		return nil
	}
	if flag.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if s.Smoke {
		if a != "" || b != "" || client != "" || server != "" {
			return errors.New("smoke does not accept remote hosts")
		}
		a, b = "127.0.0.1", "127.0.0.1"
	} else if !sshName.MatchString(client) || !sshName.MatchString(server) || client == server {
		return errors.New("specify distinct SSH aliases and both private IPs")
	}
	s.A, err = netip.ParseAddr(a)
	if err != nil {
		return err
	}
	s.B, err = netip.ParseAddr(b)
	if err != nil {
		return err
	}
	s.Seed = make([]byte, 32)
	if _, err = rand.Read(s.Seed); err != nil {
		return err
	}
	if err = s.validate(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	kit := filepath.Dir(exe)
	if out == "" {
		out = filepath.Join(kit, "results")
	}
	id := time.Now().UTC().Format("20060102-150405") + "-" + rand.Text()[:10]
	j, err := openJournal(filepath.Join(out, id))
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, j.report(s.Smoke, err), j.close())
		err = errors.Join(err, render(kit, j.dir))
	}()
	fmt.Println("Local results:", j.dir)
	ctx, interrupt := signal.NotifyContext(context.Background(), os.Interrupt)
	defer interrupt()
	ctx, cancel := context.WithTimeout(ctx, 70*time.Minute)
	defer cancel()
	return run(ctx, kit, id, client, server, s, j)
}

func main() {
	if err := execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
