package main

type RawRecord struct {
	IP         string `json:"ip"`
	SourcePort string `json:"source_port"`
	Host       string `json:"host"`
	Protocol   string `json:"protocol"`
	Banner     string `json:"banner"`
}

type Asset struct {
	IP         string              `json:"ip"`
	Host       string              `json:"host"`
	SourcePort string              `json:"source_port,omitempty"`
	Protocol   string              `json:"protocol,omitempty"`
	Services   []ServiceRecord     `json:"services"`
	DeviceInfo *InfoBlock          `json:"device_info,omitempty"`
	Answers    map[string][]string `json:"answers,omitempty"`
	RawBanner  string              `json:"raw_banner"`
}

type ServiceRecord struct {
	Port      int         `json:"port"`
	Transport string      `json:"transport"`
	Service   string      `json:"service"`
	Name      string      `json:"name,omitempty"`
	IPv4      string      `json:"ipv4,omitempty"`
	IPv6      string      `json:"ipv6,omitempty"`
	Hostname  string      `json:"hostname,omitempty"`
	TTL       string      `json:"ttl,omitempty"`
	TXT       []TXTRecord `json:"txt,omitempty"`
	RawTXT    []string    `json:"raw_txt,omitempty"`
}

type TXTRecord struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type InfoBlock struct {
	Name     string      `json:"name,omitempty"`
	IPv4     string      `json:"ipv4,omitempty"`
	IPv6     string      `json:"ipv6,omitempty"`
	Hostname string      `json:"hostname,omitempty"`
	TTL      string      `json:"ttl,omitempty"`
	TXT      []TXTRecord `json:"txt,omitempty"`
	RawTXT   []string    `json:"raw_txt,omitempty"`
}

type ParsedBanner struct {
	Services   []ServiceRecord
	DeviceInfo *InfoBlock
	Answers    map[string][]string
}
