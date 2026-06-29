package main

import (
	"encoding/binary"
	"testing"
)

func TestBuildAndParseMDNSQuery(t *testing.T) {
	packet, err := buildMDNSQuery([]dnsQuestion{newMDNSQuestion("_services._dns-sd._udp.local", dnsTypePTR)})
	if err != nil {
		t.Fatalf("buildMDNSQuery returned error: %v", err)
	}
	message, err := parseDNSMessage(packet)
	if err != nil {
		t.Fatalf("parseDNSMessage returned error: %v", err)
	}
	if got, want := len(message.Questions), 1; got != want {
		t.Fatalf("question count = %d, want %d", got, want)
	}
	question := message.Questions[0]
	if question.Name != "_services._dns-sd._udp.local" {
		t.Fatalf("question name = %q", question.Name)
	}
	if question.Type != dnsTypePTR {
		t.Fatalf("question type = %d", question.Type)
	}
	if question.Class != dnsClassIN|dnsClassQU {
		t.Fatalf("question class = %#x", question.Class)
	}
}

func TestParseDNSPTRRecord(t *testing.T) {
	var packet []byte
	packet = make([]byte, 12)
	binary.BigEndian.PutUint16(packet[6:8], 1)
	name, err := encodeDNSName("_services._dns-sd._udp.local")
	if err != nil {
		t.Fatal(err)
	}
	target, err := encodeDNSName("_http._tcp.local")
	if err != nil {
		t.Fatal(err)
	}
	packet = append(packet, name...)
	packet = binary.BigEndian.AppendUint16(packet, dnsTypePTR)
	packet = binary.BigEndian.AppendUint16(packet, dnsClassIN)
	packet = binary.BigEndian.AppendUint32(packet, 120)
	packet = binary.BigEndian.AppendUint16(packet, uint16(len(target)))
	packet = append(packet, target...)

	message, err := parseDNSMessage(packet)
	if err != nil {
		t.Fatalf("parseDNSMessage returned error: %v", err)
	}
	if got, want := len(message.Records), 1; got != want {
		t.Fatalf("record count = %d, want %d", got, want)
	}
	record := message.Records[0]
	if record.Name != "_services._dns-sd._udp.local" || record.PTR != "_http._tcp.local" {
		t.Fatalf("unexpected PTR record: %#v", record)
	}
	if record.TTL != 120 {
		t.Fatalf("TTL = %d", record.TTL)
	}
}
