package main

import (
	"errors"
	"log/slog"
	"os"
)

func main() {
	if err := execute(os.Args[1:]); err != nil {
		if !errors.Is(err, errReported) {
			slog.Error("Mio", "error", err)
		}
		os.Exit(1)
	}
}
