package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"mio/app"
	"mio/config"
	"mio/logging"
	"mio/protocol/builtin"
)

var errReported = errors.New("failure handled by configured logger")

func main() {
	if err := execute(os.Args[1:]); err != nil {
		if !errors.Is(err, errReported) {
			slog.Error("Mio", "error", err)
		}
		os.Exit(1)
	}
}

func versionString() string {
	version := "dev"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		version = info.Main.Version
	}
	return "Mio " + version
}

func printHelp(out io.Writer, flags *flag.FlagSet) {
	fmt.Fprintln(out, versionString())
	fmt.Fprintln(out, `
Usage:
  mio [options] <command> [options]
  mio --version

Commands:
  check  Validate the configuration without starting the service
  run    Start the service and automatically reload configuration changes

Options:`)
	flags.VisitAll(func(f *flag.Flag) {
		name, usage := flag.UnquoteUsage(f)
		option := "-" + f.Name
		switch f.Name {
		case "v":
			return
		case "version":
			option = "-v, --version"
		}
		if name != "" {
			option += " <" + name + ">"
			if f.DefValue != "" {
				usage += " (default " + f.DefValue + ")"
			}
		}
		fmt.Fprintf(out, "  %-24s%s\n", option, usage)
	})
	fmt.Fprintln(out, `  -h, --help              Show this help and exit

Examples:
  mio check
  mio check -c /etc/mio/config.yaml
  mio run -D /opt/mio
  mio -D /opt/mio run -c conf/node.yaml`)
}

func parseCommand(flags *flag.FlagSet, args []string) (string, error) {
	var showVersion bool
	flags.BoolVar(&showVersion, "v", false, "Show version and exit")
	flags.BoolVar(&showVersion, "version", false, "Show version and exit")
	if err := flags.Parse(args); err != nil {
		return "", err
	}
	command := flags.Arg(0)
	if command == "check" || command == "run" {
		if err := flags.Parse(flags.Args()[1:]); err != nil {
			return "", err
		}
		if flags.NArg() != 0 {
			return "", errors.New("unexpected arguments")
		}
	} else if flags.NArg() != 0 || !showVersion {
		return "", errors.New("expected command 'check' or 'run'")
	}
	if showVersion {
		return "version", nil
	}
	return command, nil
}

func execute(args []string) (result error) {
	flags := flag.NewFlagSet("mio", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	workDir := flags.String("D", "", "Working `directory` for configuration and relative paths")
	path := flags.String("c", "config.yaml", "YAML configuration `file`")
	stateDir := flags.String("state-dir", "", "Base `directory` for state.path")
	service := flags.Bool("systemd", false, "Enable systemd service integration")
	command, err := parseCommand(flags, args)
	if errors.Is(err, flag.ErrHelp) {
		printHelp(os.Stdout, flags)
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w (see 'mio -h' for usage)", err)
	}
	if command == "version" {
		fmt.Println(versionString())
		return nil
	}
	if *workDir != "" {
		if err := os.Chdir(*workDir); err != nil {
			return fmt.Errorf("working directory: %w", err)
		}
		dir, err := os.Getwd()
		if err != nil {
			return err
		}
		*workDir = dir
	}
	if *service {
		journalLogging()
	}
	load := func() (config.Config, error) {
		c, err := config.LoadWithDirs(*path, *workDir, *stateDir)
		if err != nil && *service {
			return config.Config{}, errors.New("invalid configuration, run mio check for details")
		}
		return c, err
	}
	c, err := load()
	if err != nil {
		return err
	}
	if c.Log.File() && c.Log.Level != "off" {
		if err = checkWritable(c.Log.Output, true); err != nil {
			err = fmt.Errorf("log.output %q: %w", c.Log.Output, err)
			return err
		}
	}
	if command == "check" {
		if err = app.Check(c, builtin.Lookup); err != nil {
			return err
		}
		if err = checkCache(c.State.Path); err != nil {
			return fmt.Errorf("state.path %q: %w", c.State.Path, err)
		}
		if !c.Log.File() {
			fmt.Println("configuration OK")
		}
		return nil
	}
	var out io.Writer = os.Stderr
	if c.Log.Output == "stdout" {
		out = os.Stdout
	}
	if *service && !c.Log.File() {
		out = journalWriter{out}
	}
	logger, err := logging.Open(c.Log, out, *service)
	if err != nil {
		return fmt.Errorf("log.output: %w", err)
	}
	previous := slog.Default()
	slog.SetDefault(logger.Logger)
	logger.Debug("service.configuration_loaded", "inbounds", len(c.Inbounds), "panels", len(c.Panels))
	defer func() {
		if result != nil {
			var op *net.OpError
			switch {
			case errors.Is(result, errSocket):
				logger.Error("service.failed", "reason", errSocket.Error())
			case errors.As(result, &op) && op.Op == "listen":
				logger.Error("listener.start_failed", "network", op.Net, "listen", op.Addr, "reason", logging.Reason(op))
			default:
				logger.Error("service.failed", "reason", logging.Reason(result))
			}
		} else {
			logger.Info("service.stopped")
		}
		result = errors.Join(result, logger.Close())
		slog.SetDefault(previous)
		if result != nil {
			result = errors.Join(errReported, result)
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var monitor supervisor
	if *service {
		monitor, err = systemd()
		if err != nil {
			return err
		}
	}
	return run(ctx, *path, c, load, monitor)
}

func fingerprint(path string, c config.Config) [32]byte {
	hash := sha256.New()
	add := func(file string) {
		if file == "" {
			return
		}
		st, err := os.Stat(file)
		if err != nil {
			fmt.Fprintln(hash, file, "unavailable")
			return
		}
		fmt.Fprintln(hash, file, st.ModTime().UnixNano(), st.Size())
	}
	add(path)
	for _, in := range c.Inbounds {
		if !in.Active() {
			continue
		}
		add(in.ServerKeyFile)
		add(in.DecryptionFile)
		if in.Reality != nil {
			add(in.Reality.KeyFile)
		}
		add(in.PSK)
		add(in.ObfsPassword)
		if in.TLS != nil {
			add(in.TLS.CertFile)
			add(in.TLS.KeyFile)
			add(in.TLS.ECHFile)
		}
		for _, u := range in.Users {
			add(u.Key)
			add(u.PSK)
			add(u.UserKey)
			add(u.Username)
			add(u.Password)
			add(u.UUID)
		}
	}
	var sum [32]byte
	hash.Sum(sum[:0])
	return sum
}

func run(ctx context.Context, path string, c config.Config, load func() (config.Config, error), monitor supervisor) (err error) {
	started := time.Now()
	last := fingerprint(path, c)
	s, err := app.StartContext(ctx, c, builtin.Lookup)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	if err = monitor.send("READY=1\nSTATUS=Mio local initialization complete"); err != nil {
		return err
	}
	defer func() {
		if e := monitor.send("STOPPING=1\nSTATUS=Closing sessions and saving state"); e != nil {
			slog.Warn("systemd shutdown notification failed", "reason", logging.Reason(e))
		}
	}()
	var heartbeat <-chan time.Time
	if monitor.interval > 0 {
		watch := time.NewTicker(monitor.interval)
		defer watch.Stop()
		heartbeat = watch.C
	}
	slog.Info("service.started", "duration_ms", time.Since(started).Milliseconds())
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var previousError string
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-s.Errors():
			return e
		case <-heartbeat:
			if e := monitor.send("WATCHDOG=1"); e != nil {
				slog.Warn("systemd watchdog notification failed", "reason", logging.Reason(e))
			}
		case <-ticker.C:
			if fingerprint(path, c) == last && previousError == "" {
				continue
			}
			next, e := load()
			stage := "config"
			var sum [32]byte
			if e == nil {
				stage = "apply"
				sum = fingerprint(path, next)
				e = s.Reload(next)
			}
			if e != nil {
				if e.Error() != previousError {
					reason := logging.Reason(e)
					if stage == "config" && reason == "unknown" {
						reason = "invalid_configuration"
					}
					slog.Warn("service.reload_declined", "stage", stage, "reason", reason, "hint", "run mio check")
					previousError = e.Error()
				}
				continue
			}
			c = next
			last = sum
			previousError = ""
			slog.Info("service.configuration_reloaded", "log_level", c.Log.Level)
		}
	}
}
