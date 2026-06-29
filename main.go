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

	assets, err := scanAssets(ctx, cfg)
	if err != nil {
		return err
	}
	switch cfg.Format {
	case "text":
		return RenderText(stdout, assets)
	case "json":
		return RenderJSON(stdout, assets)
	default:
		return fmt.Errorf("unsupported output format %q", cfg.Format)
	}
}

func scanAssets(ctx context.Context, cfg Config) ([]Asset, error) {
	switch cfg.Mode {
	case "local":
		return NewLocalMDNSClient(cfg).Scan(ctx)
	case "fofa":
		client := NewFOFAClient(cfg)
		records, err := client.SearchAll(ctx)
		if err != nil {
			return nil, err
		}
		return BuildAssets(records, cfg.Ports), nil
	default:
		return nil, fmt.Errorf("unsupported scan mode %q", cfg.Mode)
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
