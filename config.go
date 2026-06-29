package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

const (
	defaultFOFAEndpoint = "https://api.fofa.info/v1/search/all"
	defaultFields       = "ip,port,host,protocol,banner"
)

var errHelp = errors.New("help requested")

type Config struct {
	CIDR         string
	Network      *net.IPNet
	Mode         string
	Ports        PortSet
	PortSpec     string
	Format       string
	Limit        int
	PageSize     int
	MaxPages     int
	Timeout      time.Duration
	FOFAEmail    string
	FOFAKey      string
	FOFAEndpoint string
	Fields       string
}

func ParseConfig(args []string, stderr io.Writer, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	var cfg Config
	fs := flag.NewFlagSet("mdnsmap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.CIDR, "cidr", "", "IPv4 CIDR to query, for example 192.168.1.0/24")
	fs.StringVar(&cfg.Mode, "mode", "local", "scan mode: local or fofa")
	fs.StringVar(&cfg.PortSpec, "ports", "", "service ports to include, for example 80,445,5000-5010")
	fs.StringVar(&cfg.Format, "format", "text", "output format: text or json")
	fs.IntVar(&cfg.Limit, "limit", 100, "maximum assets or FOFA records to process")
	fs.IntVar(&cfg.PageSize, "page-size", 100, "FOFA page size")
	fs.IntVar(&cfg.MaxPages, "max-pages", 5, "maximum FOFA pages to fetch")
	fs.DurationVar(&cfg.Timeout, "timeout", 15*time.Second, "overall request timeout")
	fs.StringVar(&cfg.FOFAEmail, "fofa-email", getenv("FOFA_EMAIL"), "FOFA email, defaults to FOFA_EMAIL")
	fs.StringVar(&cfg.FOFAKey, "fofa-key", getenv("FOFA_KEY"), "FOFA API key, defaults to FOFA_KEY")
	fs.StringVar(&cfg.FOFAEndpoint, "fofa-endpoint", defaultFOFAEndpoint, "FOFA search endpoint")
	fs.StringVar(&cfg.Fields, "fields", defaultFields, "FOFA fields to request")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage:")
		fmt.Fprintln(fs.Output(), "  mdnsmap -cidr 192.168.1.0/24 -ports 80,445,5000-5010 [-mode local|fofa] [-format text|json]")
		fmt.Fprintln(fs.Output())
		fmt.Fprintln(fs.Output(), "Environment:")
		fmt.Fprintln(fs.Output(), "  FOFA_EMAIL and FOFA_KEY are only required for -mode fofa.")
		fmt.Fprintln(fs.Output())
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return Config{}, errHelp
		}
		return Config{}, err
	}

	if strings.TrimSpace(cfg.CIDR) == "" {
		return Config{}, errors.New("-cidr is required")
	}
	ip, network, err := net.ParseCIDR(cfg.CIDR)
	if err != nil {
		return Config{}, fmt.Errorf("invalid -cidr: %w", err)
	}
	if ip.To4() == nil || network.IP.To4() == nil {
		return Config{}, errors.New("-cidr must be an IPv4 CIDR")
	}
	cfg.Network = network

	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cfg.Mode != "local" && cfg.Mode != "fofa" {
		return Config{}, errors.New("-mode must be local or fofa")
	}

	if strings.TrimSpace(cfg.PortSpec) == "" {
		return Config{}, errors.New("-ports is required")
	}
	cfg.Ports, err = ParsePortSpec(cfg.PortSpec)
	if err != nil {
		return Config{}, fmt.Errorf("invalid -ports: %w", err)
	}

	cfg.Format = strings.ToLower(strings.TrimSpace(cfg.Format))
	if cfg.Format != "text" && cfg.Format != "json" {
		return Config{}, errors.New("-format must be text or json")
	}
	if cfg.Limit <= 0 {
		return Config{}, errors.New("-limit must be greater than zero")
	}
	if cfg.PageSize <= 0 {
		return Config{}, errors.New("-page-size must be greater than zero")
	}
	if cfg.MaxPages <= 0 {
		return Config{}, errors.New("-max-pages must be greater than zero")
	}
	if cfg.Timeout <= 0 {
		return Config{}, errors.New("-timeout must be greater than zero")
	}
	if strings.TrimSpace(cfg.FOFAEndpoint) == "" {
		return Config{}, errors.New("-fofa-endpoint is required")
	}
	if strings.TrimSpace(cfg.Fields) == "" {
		return Config{}, errors.New("-fields is required")
	}
	if cfg.Mode == "fofa" {
		if strings.TrimSpace(cfg.FOFAEmail) == "" {
			return Config{}, errors.New("FOFA email is required in fofa mode; set FOFA_EMAIL or pass -fofa-email")
		}
		if strings.TrimSpace(cfg.FOFAKey) == "" {
			return Config{}, errors.New("FOFA API key is required in fofa mode; set FOFA_KEY or pass -fofa-key")
		}
	}

	return cfg, nil
}
