package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	mdnsMulticastIPv4 = "224.0.0.251"
	mdnsPort          = 5353
)

var fallbackServiceTypes = []string{
	"_workstation._tcp.local",
	"_http._tcp.local",
	"_https._tcp.local",
	"_smb._tcp.local",
	"_qdiscover._tcp.local",
	"_device-info._tcp.local",
	"_afpovertcp._tcp.local",
	"_ssh._tcp.local",
	"_ipp._tcp.local",
	"_printer._tcp.local",
	"_googlecast._tcp.local",
	"_airplay._tcp.local",
	"_raop._tcp.local",
}

type LocalMDNSClient struct {
	cidr      *net.IPNet
	ports     PortSet
	limit     int
	roundWait time.Duration
}

func NewLocalMDNSClient(cfg Config) *LocalMDNSClient {
	roundWait := 2 * time.Second
	if cfg.Timeout > 0 && cfg.Timeout < roundWait {
		roundWait = cfg.Timeout
	}
	return &LocalMDNSClient{
		cidr:      cfg.Network,
		ports:     cfg.Ports,
		limit:     cfg.Limit,
		roundWait: roundWait,
	}
}

func (c *LocalMDNSClient) Scan(ctx context.Context) ([]Asset, error) {
	if c.cidr == nil {
		return nil, errors.New("local mode requires a CIDR network")
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("open UDP socket: %w", err)
	}
	defer conn.Close()

	target := &net.UDPAddr{IP: net.ParseIP(mdnsMulticastIPv4), Port: mdnsPort}
	collector := newMDNSCollector(c.cidr)

	if err := c.queryAndCollect(ctx, conn, target, []dnsQuestion{newMDNSQuestion("_services._dns-sd._udp.local", dnsTypePTR)}, collector); err != nil {
		return nil, err
	}

	serviceTypes := collector.serviceTypesWithFallback()
	if len(serviceTypes) > 0 {
		if err := c.queryAndCollect(ctx, conn, target, questionsForNames(serviceTypes, dnsTypePTR), collector); err != nil {
			return nil, err
		}
	}

	instances := collector.instanceNames()
	if len(instances) > 0 {
		if err := c.queryAndCollect(ctx, conn, target, questionsForNames(instances, dnsTypeSRV), collector); err != nil {
			return nil, err
		}
		if err := c.queryAndCollect(ctx, conn, target, questionsForNames(instances, dnsTypeTXT), collector); err != nil {
			return nil, err
		}
	}

	targets := collector.targetNames()
	if len(targets) > 0 {
		if err := c.queryAndCollect(ctx, conn, target, questionsForNames(targets, dnsTypeA), collector); err != nil {
			return nil, err
		}
		if err := c.queryAndCollect(ctx, conn, target, questionsForNames(targets, dnsTypeAAAA), collector); err != nil {
			return nil, err
		}
	}

	return collector.buildAssets(c.ports, c.limit), nil
}

func (c *LocalMDNSClient) queryAndCollect(ctx context.Context, conn *net.UDPConn, target *net.UDPAddr, questions []dnsQuestion, collector *mdnsCollector) error {
	for _, question := range questions {
		packet, err := buildMDNSQuery([]dnsQuestion{question})
		if err != nil {
			return err
		}
		if _, err := conn.WriteToUDP(packet, target); err != nil {
			return fmt.Errorf("send mDNS query for %s: %w", question.Name, err)
		}
	}
	return c.collect(ctx, conn, collector)
}

func (c *LocalMDNSClient) collect(ctx context.Context, conn *net.UDPConn, collector *mdnsCollector) error {
	deadline := time.Now().Add(c.roundWait)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	buffer := make([]byte, 9000)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if err := conn.SetReadDeadline(deadline); err != nil {
			return err
		}
		n, src, err := conn.ReadFromUDP(buffer)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return nil
			}
			return fmt.Errorf("read mDNS response: %w", err)
		}
		message, err := parseDNSMessage(buffer[:n])
		if err != nil {
			continue
		}
		collector.observe(message, src.IP)
	}
	return nil
}

func newMDNSQuestion(name string, qtype uint16) dnsQuestion {
	return dnsQuestion{Name: name, Type: qtype, Class: dnsClassIN | dnsClassQU}
}

func questionsForNames(names []string, qtype uint16) []dnsQuestion {
	questions := make([]dnsQuestion, 0, len(names))
	for _, name := range names {
		questions = append(questions, newMDNSQuestion(name, qtype))
	}
	return questions
}

type mdnsCollector struct {
	cidr           *net.IPNet
	serviceTypes   map[string]string
	instanceTypes  map[string]string
	srv            map[string]dnsRR
	txt            map[string][]string
	a              map[string][]net.IP
	aaaa           map[string][]net.IP
	sourceIPv4     map[string][]net.IP
	displayName    map[string]string
	deviceInfoKeys map[string]struct{}
}

func newMDNSCollector(cidr *net.IPNet) *mdnsCollector {
	return &mdnsCollector{
		cidr:           cidr,
		serviceTypes:   make(map[string]string),
		instanceTypes:  make(map[string]string),
		srv:            make(map[string]dnsRR),
		txt:            make(map[string][]string),
		a:              make(map[string][]net.IP),
		aaaa:           make(map[string][]net.IP),
		sourceIPv4:     make(map[string][]net.IP),
		displayName:    make(map[string]string),
		deviceInfoKeys: make(map[string]struct{}),
	}
}

func (c *mdnsCollector) observe(message dnsMessage, sourceIP net.IP) {
	for _, record := range message.Records {
		c.observeRecord(record, sourceIP)
	}
}

func (c *mdnsCollector) observeRecord(record dnsRR, sourceIP net.IP) {
	name := trimDNSDot(record.Name)
	key := canonicalDNSName(name)
	c.displayName[key] = name
	if source := sourceIP.To4(); source != nil {
		c.sourceIPv4[key] = appendUniqueIP(c.sourceIPv4[key], source)
	}

	switch record.Type {
	case dnsTypePTR:
		target := trimDNSDot(record.PTR)
		targetKey := canonicalDNSName(target)
		c.displayName[targetKey] = target
		if canonicalDNSName(name) == "_services._dns-sd._udp.local" && isServiceType(target) {
			c.serviceTypes[targetKey] = target
			return
		}
		if isServiceType(name) {
			c.serviceTypes[key] = name
			c.instanceTypes[targetKey] = name
			if canonicalDNSName(name) == "_device-info._tcp.local" {
				c.deviceInfoKeys[targetKey] = struct{}{}
			}
		}
	case dnsTypeSRV:
		c.srv[key] = record
		target := trimDNSDot(record.SRVHost)
		targetKey := canonicalDNSName(target)
		c.displayName[targetKey] = target
	case dnsTypeTXT:
		c.txt[key] = appendUniqueStrings(c.txt[key], record.TXT...)
	case dnsTypeA:
		if ip := record.IP.To4(); ip != nil {
			c.a[key] = appendUniqueIP(c.a[key], ip)
		}
	case dnsTypeAAAA:
		if record.IP != nil && record.IP.To4() == nil {
			c.aaaa[key] = appendUniqueIP(c.aaaa[key], record.IP)
		}
	}
}

func (c *mdnsCollector) serviceTypesWithFallback() []string {
	for _, serviceType := range fallbackServiceTypes {
		c.serviceTypes[canonicalDNSName(serviceType)] = serviceType
	}
	return sortedValues(c.serviceTypes)
}

func (c *mdnsCollector) instanceNames() []string {
	return sortedValues(c.instanceDisplayNames(true))
}

func (c *mdnsCollector) targetNames() []string {
	targets := make(map[string]string)
	for _, record := range c.srv {
		target := trimDNSDot(record.SRVHost)
		if target != "" {
			targets[canonicalDNSName(target)] = target
		}
	}
	return sortedValues(targets)
}

func (c *mdnsCollector) buildAssets(ports PortSet, limit int) []Asset {
	groups := make(map[string]*Asset)
	deviceInfoByIP := c.deviceInfoByIP()

	for instanceKey, serviceType := range c.instanceTypes {
		if _, isDeviceInfo := c.deviceInfoKeys[instanceKey]; isDeviceInfo {
			continue
		}
		record, ok := c.srv[instanceKey]
		if !ok || !ports.Contains(record.SRVPort) {
			continue
		}
		target := trimDNSDot(record.SRVHost)
		targetKey := canonicalDNSName(target)
		ips := c.ipv4Candidates(targetKey, instanceKey)
		for _, ip := range ips {
			if !c.inCIDR(ip) {
				continue
			}
			assetKey := ip.String() + "|" + target
			asset := groups[assetKey]
			if asset == nil {
				asset = &Asset{
					IP:         ip.String(),
					Host:       target,
					SourcePort: fmt.Sprint(mdnsPort),
					Protocol:   "mdns",
					Answers:    make(map[string][]string),
				}
				groups[assetKey] = asset
			}
			service := c.serviceFromInstance(instanceKey, serviceType, record, ip)
			asset.Services = append(asset.Services, service)
			servicePTR := serviceType
			asset.Answers["PTR"] = appendUniqueStrings(asset.Answers["PTR"], servicePTR)
			if info := deviceInfoByIP[ip.String()]; info != nil {
				asset.DeviceInfo = info
				asset.Answers["PTR"] = appendUniqueStrings(asset.Answers["PTR"], "_device-info._tcp.local")
			}
		}
	}

	assets := make([]Asset, 0, len(groups))
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		asset := groups[key]
		sort.Slice(asset.Services, func(i, j int) bool {
			if asset.Services[i].Port == asset.Services[j].Port {
				return asset.Services[i].Service < asset.Services[j].Service
			}
			return asset.Services[i].Port < asset.Services[j].Port
		})
		sort.Strings(asset.Answers["PTR"])
		asset.RawBanner = localRawBanner(*asset)
		assets = append(assets, *asset)
		if limit > 0 && len(assets) >= limit {
			break
		}
	}
	return assets
}

func (c *mdnsCollector) deviceInfoByIP() map[string]*InfoBlock {
	result := make(map[string]*InfoBlock)
	for instanceKey := range c.deviceInfoKeys {
		record, hasSRV := c.srv[instanceKey]
		target := ""
		targetKey := instanceKey
		if hasSRV {
			target = trimDNSDot(record.SRVHost)
			targetKey = canonicalDNSName(target)
		}
		ips := c.ipv4Candidates(targetKey, instanceKey)
		txt, raw := txtRecords(c.txt[instanceKey])
		info := &InfoBlock{
			Name:     instanceDisplayName(c.displayName[instanceKey], c.instanceTypes[instanceKey]),
			Hostname: target,
			TXT:      txt,
			RawTXT:   raw,
		}
		if hasSRV && record.TTL > 0 {
			info.TTL = fmt.Sprint(record.TTL)
		}
		if len(ips) > 0 {
			info.IPv4 = ips[0].String()
		}
		if values := c.aaaa[targetKey]; len(values) > 0 {
			info.IPv6 = values[0].String()
		}
		for _, ip := range ips {
			if c.inCIDR(ip) {
				result[ip.String()] = info
			}
		}
	}
	return result
}

func (c *mdnsCollector) serviceFromInstance(instanceKey, serviceType string, record dnsRR, ip net.IP) ServiceRecord {
	target := trimDNSDot(record.SRVHost)
	targetKey := canonicalDNSName(target)
	txt, rawTXT := txtRecords(c.txt[instanceKey])
	service, transport := serviceAndTransport(serviceType)
	output := ServiceRecord{
		Port:      record.SRVPort,
		Transport: transport,
		Service:   service,
		Name:      instanceDisplayName(c.displayName[instanceKey], serviceType),
		IPv4:      ip.String(),
		Hostname:  target,
		TXT:       txt,
		RawTXT:    rawTXT,
	}
	if record.TTL > 0 {
		output.TTL = fmt.Sprint(record.TTL)
	}
	if values := c.aaaa[targetKey]; len(values) > 0 {
		output.IPv6 = values[0].String()
	}
	return output
}

func (c *mdnsCollector) ipv4Candidates(targetKey, instanceKey string) []net.IP {
	var ips []net.IP
	ips = appendUniqueIP(ips, c.a[targetKey]...)
	ips = appendUniqueIP(ips, c.sourceIPv4[targetKey]...)
	ips = appendUniqueIP(ips, c.sourceIPv4[instanceKey]...)
	return ips
}

func (c *mdnsCollector) inCIDR(ip net.IP) bool {
	if ip == nil || ip.To4() == nil {
		return false
	}
	return c.cidr.Contains(ip)
}

func (c *mdnsCollector) instanceDisplayNames(includeDeviceInfo bool) map[string]string {
	names := make(map[string]string)
	for key := range c.instanceTypes {
		if !includeDeviceInfo {
			if _, ok := c.deviceInfoKeys[key]; ok {
				continue
			}
		}
		names[key] = c.displayName[key]
	}
	for key := range c.deviceInfoKeys {
		if includeDeviceInfo {
			names[key] = c.displayName[key]
		}
	}
	return names
}

func serviceAndTransport(serviceType string) (string, string) {
	parts := strings.Split(trimDNSDot(serviceType), ".")
	if len(parts) < 2 {
		return trimDNSDot(serviceType), ""
	}
	return strings.TrimPrefix(parts[0], "_"), strings.TrimPrefix(parts[1], "_")
}

func instanceDisplayName(instanceName, serviceType string) string {
	instanceName = trimDNSDot(instanceName)
	serviceType = trimDNSDot(serviceType)
	if instanceName == "" {
		return ""
	}
	suffix := "." + strings.ToLower(serviceType)
	if strings.HasSuffix(strings.ToLower(instanceName), suffix) {
		return instanceName[:len(instanceName)-len(suffix)]
	}
	return instanceName
}

func isServiceType(name string) bool {
	parts := strings.Split(canonicalDNSName(name), ".")
	if len(parts) < 3 {
		return false
	}
	return strings.HasPrefix(parts[0], "_") && (parts[1] == "_tcp" || parts[1] == "_udp") && parts[len(parts)-1] == "local"
}

func trimDNSDot(name string) string {
	return strings.TrimSuffix(strings.TrimSpace(name), ".")
}

func canonicalDNSName(name string) string {
	return strings.ToLower(trimDNSDot(name))
}

func sortedValues(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	output := make([]string, 0, len(keys))
	for _, key := range keys {
		output = append(output, values[key])
	}
	return output
}

func appendUniqueStrings(values []string, additions ...string) []string {
	seen := make(map[string]struct{}, len(values)+len(additions))
	for _, value := range values {
		seen[value] = struct{}{}
	}
	for _, value := range additions {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		values = append(values, value)
		seen[value] = struct{}{}
	}
	return values
}

func appendUniqueIP(values []net.IP, additions ...net.IP) []net.IP {
	seen := make(map[string]struct{}, len(values)+len(additions))
	for _, value := range values {
		seen[value.String()] = struct{}{}
	}
	for _, value := range additions {
		if value == nil {
			continue
		}
		key := value.String()
		if _, ok := seen[key]; ok {
			continue
		}
		values = append(values, append(net.IP(nil), value...))
		seen[key] = struct{}{}
	}
	return values
}

func txtRecords(values []string) ([]TXTRecord, []string) {
	if len(values) == 0 {
		return nil, nil
	}
	records := make([]TXTRecord, 0, len(values))
	for _, value := range values {
		key, recordValue, ok := splitKeyValue(value)
		if ok {
			records = append(records, TXTRecord{Key: key, Value: recordValue})
		}
	}
	return records, []string{strings.Join(values, ",")}
}

func localRawBanner(asset Asset) string {
	var builder strings.Builder
	builder.WriteString("services:\n")
	for _, service := range asset.Services {
		fmt.Fprintf(&builder, "%d/%s %s:\n", service.Port, service.Transport, service.Service)
		writeLocalBannerKV(&builder, "Name", service.Name)
		writeLocalBannerKV(&builder, "IPv4", service.IPv4)
		writeLocalBannerKV(&builder, "IPv6", service.IPv6)
		writeLocalBannerKV(&builder, "Hostname", service.Hostname)
		writeLocalBannerKV(&builder, "TTL", service.TTL)
		for _, line := range service.RawTXT {
			builder.WriteString(line)
			builder.WriteByte('\n')
		}
	}
	if asset.DeviceInfo != nil {
		builder.WriteString("device-info:\n")
		writeLocalBannerKV(&builder, "Name", asset.DeviceInfo.Name)
		writeLocalBannerKV(&builder, "IPv4", asset.DeviceInfo.IPv4)
		writeLocalBannerKV(&builder, "IPv6", asset.DeviceInfo.IPv6)
		writeLocalBannerKV(&builder, "Hostname", asset.DeviceInfo.Hostname)
		writeLocalBannerKV(&builder, "TTL", asset.DeviceInfo.TTL)
		for _, line := range asset.DeviceInfo.RawTXT {
			builder.WriteString(line)
			builder.WriteByte('\n')
		}
	}
	if len(asset.Answers) > 0 {
		builder.WriteString("answers:\n")
		keys := make([]string, 0, len(asset.Answers))
		for key := range asset.Answers {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			builder.WriteString(key)
			builder.WriteString(":\n")
			for _, value := range asset.Answers[key] {
				builder.WriteString(value)
				builder.WriteByte('\n')
			}
		}
	}
	return strings.TrimRight(builder.String(), "\n")
}

func writeLocalBannerKV(builder *strings.Builder, key, value string) {
	if value == "" {
		return
	}
	builder.WriteString(key)
	builder.WriteByte('=')
	builder.WriteString(value)
	builder.WriteByte('\n')
}
