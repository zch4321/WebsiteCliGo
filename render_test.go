package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRenderTextIncludesDeepBannerFields(t *testing.T) {
	ports, err := ParsePortSpec("5000")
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

	var out bytes.Buffer
	if err := RenderText(&out, assets); err != nil {
		t.Fatalf("RenderText returned error: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"ip=192.0.2.10",
		"host=slw-nas.local",
		"5000/tcp http:",
		"5000/tcp qdiscover:",
		"accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214",
		"answers:",
		"_qdiscover._tcp.local",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("text output did not contain %q:\n%s", want, text)
		}
	}
}

func TestRenderJSON(t *testing.T) {
	assets := []Asset{{
		IP:   "192.0.2.10",
		Host: "nas.local",
		Services: []ServiceRecord{{
			Port:      80,
			Transport: "tcp",
			Service:   "http",
		}},
	}}
	var out bytes.Buffer
	if err := RenderJSON(&out, assets); err != nil {
		t.Fatalf("RenderJSON returned error: %v", err)
	}
	var decoded struct {
		Assets []Asset `json:"assets"`
	}
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if got, want := decoded.Assets[0].Services[0].Service, "http"; got != want {
		t.Fatalf("service = %q, want %q", got, want)
	}
}
