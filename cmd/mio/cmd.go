package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	logging "mio/log"
	"mio/option"
)

var errReported = errors.New("failure handled by configured logger")

func printHelp(out io.Writer, flags *flag.FlagSet) {
	fmt.Fprintln(out, versionString())
	fmt.Fprintln(out, `
Usage:
  mio [options] <command> [options]
  mio --version

Commands:
  check  Validate the configuration without starting the service
  run    Start the service and watch certificates and rule sets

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
	c, err := option.LoadWithDirs(*path, *workDir, *stateDir)
	if err != nil {
		if *service {
			return errors.New("invalid configuration, run mio check for details")
		}
		return err
	}
	if c.Log.File() && c.Log.Level != "off" {
		if err = checkWritable(c.Log.Output, true); err != nil {
			err = fmt.Errorf("log.output %q: %w", c.Log.Output, err)
			return err
		}
	}
	if command == "check" {
		return checkConfig(c)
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
	return run(ctx, c, monitor)
}
