package main

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestFOFARealSmoke(t *testing.T) {
	email := os.Getenv("FOFA_EMAIL")
	key := os.Getenv("FOFA_KEY")
	if email == "" || key == "" {
		t.Skip("FOFA_EMAIL and FOFA_KEY are not set")
	}
	cidr := os.Getenv("FOFA_TEST_CIDR")
	if cidr == "" {
		cidr = "1.1.1.1/32"
	}

	cfg := Config{
		CIDR:         cidr,
		FOFAEmail:    email,
		FOFAKey:      key,
		FOFAEndpoint: defaultFOFAEndpoint,
		Fields:       defaultFields,
		Limit:        1,
		PageSize:     1,
		MaxPages:     1,
		Timeout:      15 * time.Second,
	}
	client := NewFOFAClient(cfg)
	if _, err := client.SearchAll(context.Background()); err != nil {
		t.Fatalf("real FOFA smoke test failed: %v", err)
	}
}
