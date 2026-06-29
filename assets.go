package main

func BuildAssets(records []RawRecord, ports PortSet) []Asset {
	assets := make([]Asset, 0, len(records))
	for _, record := range records {
		parsed := ParseMDNSBanner(record.Banner)
		services := filterServices(parsed.Services, ports)
		if len(services) == 0 {
			continue
		}

		asset := Asset{
			IP:         record.IP,
			Host:       chooseHost(record.Host, services, parsed.DeviceInfo),
			SourcePort: record.SourcePort,
			Protocol:   record.Protocol,
			Services:   services,
			DeviceInfo: parsed.DeviceInfo,
			Answers:    parsed.Answers,
			RawBanner:  record.Banner,
		}
		if asset.IP == "" {
			asset.IP = chooseIP(services, parsed.DeviceInfo)
		}
		assets = append(assets, asset)
	}
	return assets
}

func filterServices(services []ServiceRecord, ports PortSet) []ServiceRecord {
	filtered := make([]ServiceRecord, 0, len(services))
	for _, service := range services {
		if ports.Contains(service.Port) {
			filtered = append(filtered, service)
		}
	}
	return filtered
}

func chooseHost(fofaHost string, services []ServiceRecord, info *InfoBlock) string {
	for _, service := range services {
		if service.Hostname != "" {
			return service.Hostname
		}
	}
	if info != nil && info.Hostname != "" {
		return info.Hostname
	}
	return fofaHost
}

func chooseIP(services []ServiceRecord, info *InfoBlock) string {
	for _, service := range services {
		if service.IPv4 != "" {
			return service.IPv4
		}
	}
	if info != nil {
		return info.IPv4
	}
	return ""
}
