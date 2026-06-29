package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	dnsClassIN     uint16 = 1
	dnsClassQU     uint16 = 0x8000
	dnsTypeA       uint16 = 1
	dnsTypePTR     uint16 = 12
	dnsTypeTXT     uint16 = 16
	dnsTypeAAAA    uint16 = 28
	dnsTypeSRV     uint16 = 33
	maxDNSNameJump        = 128
)

type dnsQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

type dnsMessage struct {
	Questions []dnsQuestion
	Records   []dnsRR
}

type dnsRR struct {
	Name     string
	Type     uint16
	Class    uint16
	TTL      uint32
	PTR      string
	TXT      []string
	SRVPort  int
	SRVHost  string
	IP       net.IP
	RawRData []byte
}

func buildMDNSQuery(questions []dnsQuestion) ([]byte, error) {
	if len(questions) == 0 {
		return nil, errors.New("at least one question is required")
	}
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(questions)))
	for _, question := range questions {
		name, err := encodeDNSName(question.Name)
		if err != nil {
			return nil, err
		}
		packet = append(packet, name...)
		packet = binary.BigEndian.AppendUint16(packet, question.Type)
		class := question.Class
		if class == 0 {
			class = dnsClassIN | dnsClassQU
		}
		packet = binary.BigEndian.AppendUint16(packet, class)
	}
	return packet, nil
}

func encodeDNSName(name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return []byte{0}, nil
	}
	var encoded []byte
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			return nil, fmt.Errorf("empty DNS label in %q", name)
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("DNS label %q is longer than 63 bytes", label)
		}
		encoded = append(encoded, byte(len(label)))
		encoded = append(encoded, []byte(label)...)
	}
	encoded = append(encoded, 0)
	return encoded, nil
}

func parseDNSMessage(packet []byte) (dnsMessage, error) {
	if len(packet) < 12 {
		return dnsMessage{}, errors.New("DNS packet is shorter than header")
	}
	qdCount := int(binary.BigEndian.Uint16(packet[4:6]))
	anCount := int(binary.BigEndian.Uint16(packet[6:8]))
	nsCount := int(binary.BigEndian.Uint16(packet[8:10]))
	arCount := int(binary.BigEndian.Uint16(packet[10:12]))

	offset := 12
	message := dnsMessage{
		Questions: make([]dnsQuestion, 0, qdCount),
		Records:   make([]dnsRR, 0, anCount+nsCount+arCount),
	}
	for i := 0; i < qdCount; i++ {
		name, next, err := readDNSName(packet, offset)
		if err != nil {
			return dnsMessage{}, err
		}
		offset = next
		if offset+4 > len(packet) {
			return dnsMessage{}, errors.New("truncated DNS question")
		}
		message.Questions = append(message.Questions, dnsQuestion{
			Name:  name,
			Type:  binary.BigEndian.Uint16(packet[offset : offset+2]),
			Class: binary.BigEndian.Uint16(packet[offset+2 : offset+4]),
		})
		offset += 4
	}

	for i := 0; i < anCount+nsCount+arCount; i++ {
		record, next, err := readDNSRR(packet, offset)
		if err != nil {
			return dnsMessage{}, err
		}
		message.Records = append(message.Records, record)
		offset = next
	}
	return message, nil
}

func readDNSRR(packet []byte, offset int) (dnsRR, int, error) {
	name, next, err := readDNSName(packet, offset)
	if err != nil {
		return dnsRR{}, 0, err
	}
	offset = next
	if offset+10 > len(packet) {
		return dnsRR{}, 0, errors.New("truncated DNS resource record")
	}
	record := dnsRR{
		Name:  name,
		Type:  binary.BigEndian.Uint16(packet[offset : offset+2]),
		Class: binary.BigEndian.Uint16(packet[offset+2 : offset+4]),
		TTL:   binary.BigEndian.Uint32(packet[offset+4 : offset+8]),
	}
	rdLength := int(binary.BigEndian.Uint16(packet[offset+8 : offset+10]))
	rdataStart := offset + 10
	rdataEnd := rdataStart + rdLength
	if rdataEnd > len(packet) {
		return dnsRR{}, 0, errors.New("truncated DNS resource data")
	}
	record.RawRData = append([]byte(nil), packet[rdataStart:rdataEnd]...)

	switch record.Type {
	case dnsTypePTR:
		record.PTR, _, err = readDNSName(packet, rdataStart)
	case dnsTypeSRV:
		if rdLength < 7 {
			err = errors.New("truncated SRV record")
			break
		}
		record.SRVPort = int(binary.BigEndian.Uint16(packet[rdataStart+4 : rdataStart+6]))
		record.SRVHost, _, err = readDNSName(packet, rdataStart+6)
	case dnsTypeTXT:
		record.TXT = parseDNSTXT(packet[rdataStart:rdataEnd])
	case dnsTypeA:
		if rdLength == net.IPv4len {
			record.IP = net.IPv4(packet[rdataStart], packet[rdataStart+1], packet[rdataStart+2], packet[rdataStart+3])
		}
	case dnsTypeAAAA:
		if rdLength == net.IPv6len {
			record.IP = append(net.IP(nil), packet[rdataStart:rdataEnd]...)
		}
	}
	if err != nil {
		return dnsRR{}, 0, err
	}
	return record, rdataEnd, nil
}

func readDNSName(packet []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(packet) {
		return "", 0, errors.New("DNS name offset is outside packet")
	}
	var labels []string
	next := offset
	jumped := false

	for jumps := 0; jumps < maxDNSNameJump; jumps++ {
		if offset >= len(packet) {
			return "", 0, errors.New("truncated DNS name")
		}
		length := int(packet[offset])
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(packet) {
				return "", 0, errors.New("truncated DNS compression pointer")
			}
			pointer := ((length & 0x3F) << 8) | int(packet[offset+1])
			if pointer >= len(packet) {
				return "", 0, errors.New("DNS compression pointer is outside packet")
			}
			if !jumped {
				next = offset + 2
			}
			offset = pointer
			jumped = true
			continue
		}
		if length&0xC0 != 0 {
			return "", 0, errors.New("unsupported DNS label type")
		}
		offset++
		if length == 0 {
			if !jumped {
				next = offset
			}
			return strings.Join(labels, "."), next, nil
		}
		if offset+length > len(packet) {
			return "", 0, errors.New("truncated DNS label")
		}
		labels = append(labels, string(packet[offset:offset+length]))
		offset += length
	}
	return "", 0, errors.New("too many DNS compression jumps")
}

func parseDNSTXT(data []byte) []string {
	var values []string
	for offset := 0; offset < len(data); {
		length := int(data[offset])
		offset++
		if offset+length > len(data) {
			break
		}
		values = append(values, string(data[offset:offset+length]))
		offset += length
	}
	return values
}
