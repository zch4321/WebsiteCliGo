package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv); err != nil {
		if !errors.Is(err, errHelp) {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		os.Exit(exitCode(err))
	}
}

func run(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	cfg, err := ParseConfig(args, stderr, getenv)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()

	client := NewFOFAClient(cfg)
	records, err := client.SearchAll(ctx)
	if err != nil {
		return err
	}

	assets := BuildAssets(records, cfg.Ports)
	switch cfg.Format {
	case "text":
		return RenderText(stdout, assets)
	case "json":
		return RenderJSON(stdout, assets)
	default:
		return fmt.Errorf("unsupported output format %q", cfg.Format)
	}
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, errHelp) {
		return 0
	}
	return 1
}
