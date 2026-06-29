package main

import "testing"

func TestBuildAssetsFiltersByParsedServicePort(t *testing.T) {
	ports, err := ParsePortSpec("445,5000")
	if err != nil {
		t.Fatal(err)
	}
	assets := BuildAssets([]RawRecord{{
		IP:         "192.0.2.10",
		SourcePort: "5353",
		Host:       "fallback.local",
		Protocol:   "mdns",
		Banner:     sampleBanner,
	}}, ports)
	if got, want := len(assets), 1; got != want {
		t.Fatalf("asset count = %d, want %d", got, want)
	}
	if assets[0].Host != "slw-nas.local" {
		t.Fatalf("host = %q", assets[0].Host)
	}
	if got, want := len(assets[0].Services), 3; got != want {
		t.Fatalf("filtered service count = %d, want %d", got, want)
	}
	for _, service := range assets[0].Services {
		if service.Port != 445 && service.Port != 5000 {
			t.Fatalf("unexpected service port %d", service.Port)
		}
	}
}
