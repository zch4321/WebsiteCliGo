package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseConfigDefaultsToLocalWithoutFOFACredentials(t *testing.T) {
	cfg, err := ParseConfig([]string{"-cidr", "192.0.2.0/24", "-ports", "80,443"}, &bytes.Buffer{}, func(string) string {
		return ""
	})
	if err != nil {
		t.Fatalf("ParseConfig returned error: %v", err)
	}
	if cfg.Mode != "local" {
		t.Fatalf("mode = %q, want local", cfg.Mode)
	}
	if cfg.Network == nil || !cfg.Network.Contains(parseTestIP("192.0.2.10")) {
		t.Fatal("expected parsed CIDR network")
	}
}

func TestParseConfigRequiresFOFACredentialsOnlyInFOFAMode(t *testing.T) {
	_, err := ParseConfig([]string{"-mode", "fofa", "-cidr", "192.0.2.0/24", "-ports", "80"}, &bytes.Buffer{}, func(string) string {
		return ""
	})
	if err == nil {
		t.Fatal("expected fofa mode to require credentials")
	}
	if !strings.Contains(err.Error(), "FOFA email") {
		t.Fatalf("unexpected error: %v", err)
	}
}
