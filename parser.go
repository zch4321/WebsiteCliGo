package main

import (
	"regexp"
	"strconv"
	"strings"
)

var serviceHeaderPattern = regexp.MustCompile(`^([0-9]{1,5})/([A-Za-z0-9]+)\s+([^:]+):$`)

func ParseMDNSBanner(banner string) ParsedBanner {
	lines := splitBannerLines(banner)
	parsed := ParsedBanner{Answers: make(map[string][]string)}

	var currentService *ServiceRecord
	var currentInfo *InfoBlock
	var currentAnswerType string
	section := ""

	flushService := func() {
		if currentService != nil {
			parsed.Services = append(parsed.Services, *currentService)
			currentService = nil
		}
	}
	flushInfo := func() {
		if currentInfo != nil {
			parsed.DeviceInfo = currentInfo
			currentInfo = nil
		}
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		switch trimmed {
		case "services:":
			flushService()
			flushInfo()
			section = "services"
			currentAnswerType = ""
			continue
		case "device-info:":
			flushService()
			flushInfo()
			section = "device-info"
			currentInfo = &InfoBlock{}
			currentAnswerType = ""
			continue
		case "answers:":
			flushService()
			flushInfo()
			section = "answers"
			currentAnswerType = ""
			continue
		}

		if matches := serviceHeaderPattern.FindStringSubmatch(trimmed); matches != nil {
			flushService()
			flushInfo()
			section = "services"
			port, err := strconv.Atoi(matches[1])
			if err != nil || port < 1 || port > 65535 {
				continue
			}
			currentService = &ServiceRecord{
				Port:      port,
				Transport: strings.ToLower(matches[2]),
				Service:   strings.TrimSpace(matches[3]),
			}
			currentAnswerType = ""
			continue
		}

		switch section {
		case "services":
			if currentService != nil {
				applyServiceLine(currentService, trimmed)
			}
		case "device-info":
			if currentInfo != nil {
				applyInfoLine(currentInfo, trimmed)
			}
		case "answers":
			if strings.HasSuffix(trimmed, ":") {
				currentAnswerType = strings.TrimSuffix(trimmed, ":")
				if _, ok := parsed.Answers[currentAnswerType]; !ok {
					parsed.Answers[currentAnswerType] = nil
				}
				continue
			}
			if currentAnswerType != "" {
				parsed.Answers[currentAnswerType] = append(parsed.Answers[currentAnswerType], trimmed)
			}
		}
	}

	flushService()
	flushInfo()
	if len(parsed.Answers) == 0 {
		parsed.Answers = nil
	}
	return parsed
}

func splitBannerLines(banner string) []string {
	banner = strings.ReplaceAll(banner, "\r\n", "\n")
	banner = strings.ReplaceAll(banner, "\r", "\n")
	return strings.Split(banner, "\n")
}

func applyServiceLine(service *ServiceRecord, line string) {
	key, value, ok := splitKeyValue(line)
	if !ok {
		addRawTXT(&service.RawTXT, &service.TXT, line)
		return
	}
	switch key {
	case "Name":
		service.Name = value
	case "IPv4":
		service.IPv4 = value
	case "IPv6":
		service.IPv6 = value
	case "Hostname":
		service.Hostname = value
	case "TTL":
		service.TTL = value
	default:
		addRawTXT(&service.RawTXT, &service.TXT, line)
	}
}

func applyInfoLine(info *InfoBlock, line string) {
	key, value, ok := splitKeyValue(line)
	if !ok {
		addRawTXT(&info.RawTXT, &info.TXT, line)
		return
	}
	switch key {
	case "Name":
		info.Name = value
	case "IPv4":
		info.IPv4 = value
	case "IPv6":
		info.IPv6 = value
	case "Hostname":
		info.Hostname = value
	case "TTL":
		info.TTL = value
	default:
		addRawTXT(&info.RawTXT, &info.TXT, line)
	}
}

func splitKeyValue(line string) (string, string, bool) {
	key, value, ok := strings.Cut(line, "=")
	if !ok {
		return "", "", false
	}
	key = strings.TrimSpace(key)
	value = strings.TrimSpace(value)
	if key == "" {
		return "", "", false
	}
	return key, value, true
}

func addRawTXT(raw *[]string, parsed *[]TXTRecord, line string) {
	*raw = append(*raw, line)
	for _, item := range strings.Split(line, ",") {
		key, value, ok := splitKeyValue(item)
		if !ok {
			continue
		}
		*parsed = append(*parsed, TXTRecord{Key: key, Value: value})
	}
}
