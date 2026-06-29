package main

import "testing"

const sampleBanner = `services:
9/tcp workstation:
Name=slw-nas [24:5e:be:69:a3:13]
IPv4=x.x.x.x
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
5000/tcp http:
Name=slw-nas
IPv4=x.x.x.x
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
path=/
445/tcp smb:
Name=slw-nas
IPv4=x.x.x.x
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
5000/tcp qdiscover:
Name=slw-nas
IPv4=x.x.x.x
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214
device-info:
Name=slw-nas(AFP)
IPv4=x.x.x.x
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
model=Xserve
548/tcp afpovertcp:
Name=slw-nas(AFP)
IPv4=x.x.x.x
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
answers:
PTR:
_workstation._tcp.local
_http._tcp.local
_smb._tcp.local
_qdiscover._tcp.local
_device-info._tcp.local
_afpovertcp._tcp.local`

func TestParseMDNSBanner(t *testing.T) {
	parsed := ParseMDNSBanner(sampleBanner)
	if got, want := len(parsed.Services), 5; got != want {
		t.Fatalf("service count = %d, want %d", got, want)
	}

	qdiscover := findService(parsed.Services, "qdiscover")
	if qdiscover == nil {
		t.Fatal("qdiscover service not found")
	}
	if qdiscover.Port != 5000 || qdiscover.Transport != "tcp" {
		t.Fatalf("qdiscover endpoint = %d/%s", qdiscover.Port, qdiscover.Transport)
	}
	if qdiscover.Hostname != "slw-nas.local" {
		t.Fatalf("qdiscover hostname = %q", qdiscover.Hostname)
	}
	if !hasTXT(qdiscover.TXT, "model", "TS-X64") {
		t.Fatalf("qdiscover TXT did not include model=TS-X64: %#v", qdiscover.TXT)
	}
	if !hasTXT(qdiscover.TXT, "fwVer", "5.2.9") {
		t.Fatalf("qdiscover TXT did not include fwVer=5.2.9: %#v", qdiscover.TXT)
	}

	if parsed.DeviceInfo == nil {
		t.Fatal("device-info not found")
	}
	if parsed.DeviceInfo.Name != "slw-nas(AFP)" {
		t.Fatalf("device-info name = %q", parsed.DeviceInfo.Name)
	}
	if !hasTXT(parsed.DeviceInfo.TXT, "model", "Xserve") {
		t.Fatalf("device-info TXT did not include model=Xserve: %#v", parsed.DeviceInfo.TXT)
	}

	ptrs := parsed.Answers["PTR"]
	if got, want := len(ptrs), 6; got != want {
		t.Fatalf("PTR count = %d, want %d", got, want)
	}
	if ptrs[0] != "_workstation._tcp.local" {
		t.Fatalf("first PTR = %q", ptrs[0])
	}
}

func findService(services []ServiceRecord, name string) *ServiceRecord {
	for i := range services {
		if services[i].Service == name {
			return &services[i]
		}
	}
	return nil
}

func hasTXT(records []TXTRecord, key, value string) bool {
	for _, record := range records {
		if record.Key == key && record.Value == value {
			return true
		}
	}
	return false
}
