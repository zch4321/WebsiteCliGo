package main

import (
	"fmt"
	"strconv"
	"strings"
)

type PortSet map[int]struct{}

func ParsePortSpec(spec string) (PortSet, error) {
	ports := make(PortSet)
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty port segment in %q", spec)
		}
		if strings.Contains(part, "-") {
			bounds := strings.Split(part, "-")
			if len(bounds) != 2 {
				return nil, fmt.Errorf("invalid range %q", part)
			}
			start, err := parsePort(bounds[0])
			if err != nil {
				return nil, err
			}
			end, err := parsePort(bounds[1])
			if err != nil {
				return nil, err
			}
			if start > end {
				return nil, fmt.Errorf("range start %d is greater than end %d", start, end)
			}
			for port := start; port <= end; port++ {
				ports[port] = struct{}{}
			}
			continue
		}
		port, err := parsePort(part)
		if err != nil {
			return nil, err
		}
		ports[port] = struct{}{}
	}
	return ports, nil
}

func parsePort(value string) (int, error) {
	value = strings.TrimSpace(value)
	port, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("port %q is not a number", value)
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("port %d is outside 1-65535", port)
	}
	return port, nil
}

func (p PortSet) Contains(port int) bool {
	_, ok := p[port]
	return ok
}
