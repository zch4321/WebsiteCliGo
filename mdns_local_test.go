package main

import (
	"net"
	"testing"
)

func TestMDNSCollectorBuildAssets(t *testing.T) {
	_, network, err := net.ParseCIDR("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	collector := newMDNSCollector(network)
	source := parseTestIP("192.0.2.10")
	collector.observe(dnsMessage{Records: []dnsRR{
		{Name: "_services._dns-sd._udp.local", Type: dnsTypePTR, TTL: 120, PTR: "_http._tcp.local"},
		{Name: "_http._tcp.local", Type: dnsTypePTR, TTL: 120, PTR: "NAS._http._tcp.local"},
		{Name: "NAS._http._tcp.local", Type: dnsTypeSRV, TTL: 120, SRVPort: 5000, SRVHost: "nas.local"},
		{Name: "NAS._http._tcp.local", Type: dnsTypeTXT, TTL: 120, TXT: []string{"path=/", "model=TS-X64", "fwVer=5.2.9"}},
		{Name: "nas.local", Type: dnsTypeA, TTL: 120, IP: source},
		{Name: "nas.local", Type: dnsTypeAAAA, TTL: 120, IP: net.ParseIP("fe80::1")},
	}}, source)

	ports, err := ParsePortSpec("5000")
	if err != nil {
		t.Fatal(err)
	}
	assets := collector.buildAssets(ports, 10)
	if got, want := len(assets), 1; got != want {
		t.Fatalf("asset count = %d, want %d", got, want)
	}
	asset := assets[0]
	if asset.IP != "192.0.2.10" {
		t.Fatalf("asset IP = %q", asset.IP)
	}
	if asset.Host != "nas.local" {
		t.Fatalf("asset host = %q", asset.Host)
	}
	if got, want := len(asset.Services), 1; got != want {
		t.Fatalf("service count = %d, want %d", got, want)
	}
	service := asset.Services[0]
	if service.Port != 5000 || service.Transport != "tcp" || service.Service != "http" {
		t.Fatalf("unexpected service: %#v", service)
	}
	if service.Name != "NAS" {
		t.Fatalf("service name = %q", service.Name)
	}
	if !hasTXT(service.TXT, "model", "TS-X64") || !hasTXT(service.TXT, "fwVer", "5.2.9") {
		t.Fatalf("service TXT missing deep fields: %#v", service.TXT)
	}
	if got := asset.Answers["PTR"]; len(got) != 1 || got[0] != "_http._tcp.local" {
		t.Fatalf("PTR answers = %#v", got)
	}
	if asset.RawBanner == "" {
		t.Fatal("expected raw banner to be generated")
	}
}

func TestMDNSCollectorFiltersCIDRAndPort(t *testing.T) {
	_, network, err := net.ParseCIDR("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	collector := newMDNSCollector(network)
	collector.observe(dnsMessage{Records: []dnsRR{
		{Name: "_ssh._tcp.local", Type: dnsTypePTR, PTR: "Host._ssh._tcp.local"},
		{Name: "Host._ssh._tcp.local", Type: dnsTypeSRV, SRVPort: 22, SRVHost: "host.local"},
		{Name: "host.local", Type: dnsTypeA, IP: parseTestIP("198.51.100.10")},
	}}, parseTestIP("198.51.100.10"))
	ports, err := ParsePortSpec("22")
	if err != nil {
		t.Fatal(err)
	}
	if assets := collector.buildAssets(ports, 10); len(assets) != 0 {
		t.Fatalf("expected CIDR filtering to remove asset: %#v", assets)
	}

	collector = newMDNSCollector(network)
	collector.observe(dnsMessage{Records: []dnsRR{
		{Name: "_ssh._tcp.local", Type: dnsTypePTR, PTR: "Host._ssh._tcp.local"},
		{Name: "Host._ssh._tcp.local", Type: dnsTypeSRV, SRVPort: 22, SRVHost: "host.local"},
		{Name: "host.local", Type: dnsTypeA, IP: parseTestIP("192.0.2.20")},
	}}, parseTestIP("192.0.2.20"))
	ports, err = ParsePortSpec("80")
	if err != nil {
		t.Fatal(err)
	}
	if assets := collector.buildAssets(ports, 10); len(assets) != 0 {
		t.Fatalf("expected port filtering to remove asset: %#v", assets)
	}
}

func parseTestIP(value string) net.IP {
	return net.ParseIP(value).To4()
}
