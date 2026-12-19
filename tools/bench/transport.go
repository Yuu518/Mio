package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

type peer struct {
	role, host, dir string
	process         *exec.Cmd
	input           io.WriteCloser
	events          chan message
	closed          chan error
	ready           map[string]any
	stderr          *os.File
	created         bool
}

func shellArgs(host string) []string {
	args := []string{"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "RequestTTY=no", "-o", "ConnectTimeout=30", "-o", "ServerAliveInterval=8", "-o", "ServerAliveCountMax=3", "-o", "ClearAllForwardings=yes"}
	if path := os.Getenv("MIO_LAB_SSH_CONFIG"); path != "" {
		args = append(args, "-F", path)
	}
	return append(args, host)
}

func runSSH(ctx context.Context, host, line string) error {
	cmd := exec.CommandContext(ctx, "ssh", append(shellArgs(host), line)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ssh %s: %w: %s", host, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (p *peer) deploy(ctx context.Context, kit string) error {
	dir := p.dir
	if err := runSSH(ctx, p.host, "set -eu; umask 077; test \"$(uname -sm)\" = 'Linux x86_64'; mkdir "+dir+"; mkdir "+dir+"/.build-deps"); err != nil {
		return err
	}
	p.created = true
	args := shellArgs(p.host)
	args = args[:len(args)-1]
	args = append(args, "agent")
	if p.role == "B" {
		args = append(args, "recovery")
	}
	args = append(args, p.host+":"+dir+"/")
	cmd := exec.CommandContext(ctx, "scp", args...)
	cmd.Dir = kit
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("upload %s: %w: %s", p.host, err, out)
	}
	return nil
}

func (p *peer) close() {
	if p.input != nil {
		p.input.Close()
		select {
		case <-p.closed:
		case <-time.After(15 * time.Second):
			p.process.Process.Kill()
			<-p.closed
		}
	}
	if p.stderr != nil {
		p.stderr.Close()
	}
	if p.created {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := runSSH(ctx, p.host, "set -eu; cd "+p.dir+"; rm -f ./agent ./recovery; rmdir .build-deps; cd ..; rmdir "+p.dir); err != nil {
			fmt.Fprintf(os.Stderr, "check temporary directory %s:%s (%v)\n", p.host, p.dir, err)
		}
	}
}

func startPeer(ctx context.Context, role, host, kit, id string, s settings, log *journal) (*peer, error) {
	p := &peer{role: role, host: host, events: make(chan message, 8), closed: make(chan error, 1)}
	ok := false
	defer func() {
		if !ok {
			p.close()
		}
	}()
	var cmd *exec.Cmd
	if s.Smoke {
		name := "agent"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		cmd = exec.CommandContext(ctx, filepath.Join(kit, name), "-test.run=^TestMioAgent$", "-test.timeout=5m")
		cmd.Env = append(os.Environ(), "MIO_BENCH_AGENT=1")
	} else {
		p.dir = ".mio-lab-" + id + "-" + role
		setup, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		if err := p.deploy(setup, kit); err != nil {
			return nil, err
		}
		script := "set -eu; cd " + p.dir + "; umask 077; chmod 700 agent"
		if role == "B" {
			script += " recovery"
		}
		script += "; ulimit -Sn 16384 || ulimit -Sn 8192; export TMPDIR=\"$PWD/.build-deps\" MIO_BENCH_AGENT=1; exec ./agent '-test.run=^TestMioAgent$' -test.timeout=80m"
		cmd = exec.CommandContext(ctx, "ssh", append(shellArgs(host), script)...)
	}
	var err error
	p.stderr, err = os.OpenFile(filepath.Join(log.dir, role+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	cmd.Stderr = p.stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	p.process, p.input = cmd, input
	go func() {
		scanner := bufio.NewScanner(out)
		scanner.Buffer(make([]byte, 64<<10), 4<<20)
		var failure error
		for scanner.Scan() {
			var m message
			if err := json.Unmarshal(scanner.Bytes(), &m); err != nil || m.Kind == "" {
				fmt.Fprintln(p.stderr, scanner.Text())
				continue
			}
			if err := log.record(role, m); err != nil {
				failure = err
				cmd.Process.Kill()
				break
			}
			if m.Kind != "sample" {
				p.events <- m
			}
		}
		if scanner.Err() != nil {
			cmd.Process.Kill()
		}
		failure = errors.Join(failure, scanner.Err(), cmd.Wait())
		p.closed <- failure
		close(p.events)
	}()
	if err = json.NewEncoder(p.input).Encode(s); err != nil {
		return nil, err
	}
	m, err := p.receive(ctx, "", 30*time.Second)
	if err != nil {
		return nil, err
	}
	ips, _ := m.Values["addresses"].(string)
	want := s.A
	if role == "B" {
		want = s.B
	}
	if m.Kind != "ready" || !slices.Contains(strings.Split(ips, ","), want.String()) {
		return nil, fmt.Errorf("%s: private address %s not on this host (%s)", role, want, ips)
	}
	p.ready = m.Values
	fmt.Printf("%s  %s  %v CPUs\n", role, want, p.ready["cpus"])
	ok = true
	return p, nil
}

func (p *peer) receive(ctx context.Context, name string, timeout time.Duration) (message, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-timer.C:
		return message{}, fmt.Errorf("%s %s: timeout", p.role, name)
	case <-ctx.Done():
		return message{}, ctx.Err()
	case m, ok := <-p.events:
		if !ok {
			err := <-p.closed
			p.closed <- err
			return message{}, errors.Join(fmt.Errorf("lost agent %s, check %s.log", p.role, p.role), err)
		}
		if m.Name != name {
			return m, fmt.Errorf("unexpected response %s", m.Name)
		}
		return m, nil
	}
}

func (p *peer) call(ctx context.Context, cmd command, timeout time.Duration) (message, error) {
	if err := json.NewEncoder(p.input).Encode(cmd); err != nil {
		return message{}, err
	}
	return p.receive(ctx, cmd.Name, timeout)
}
