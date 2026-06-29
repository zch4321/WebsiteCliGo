package main

import "testing"

func TestParsePortSpec(t *testing.T) {
	ports, err := ParsePortSpec("80,445,5000-5002")
	if err != nil {
		t.Fatalf("ParsePortSpec returned error: %v", err)
	}
	for _, port := range []int{80, 445, 5000, 5001, 5002} {
		if !ports.Contains(port) {
			t.Fatalf("expected port %d to be present", port)
		}
	}
	if ports.Contains(81) {
		t.Fatal("did not expect port 81")
	}
}

func TestParsePortSpecRejectsInvalidInput(t *testing.T) {
	tests := []string{
		"",
		"0",
		"65536",
		"abc",
		"100-99",
		"80,,443",
		"1-2-3",
	}
	for _, tt := range tests {
		if _, err := ParsePortSpec(tt); err == nil {
			t.Fatalf("expected %q to fail", tt)
		}
	}
}
