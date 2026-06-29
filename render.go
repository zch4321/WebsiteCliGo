package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
)

func RenderJSON(w io.Writer, assets []Asset) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(struct {
		Assets []Asset `json:"assets"`
	}{Assets: assets})
}

func RenderText(w io.Writer, assets []Asset) error {
	if len(assets) == 0 {
		_, err := fmt.Fprintln(w, "assets: 0")
		return err
	}
	for i, asset := range assets {
		if i > 0 {
			if _, err := fmt.Fprintln(w); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w, "asset:"); err != nil {
			return err
		}
		writeKV(w, "ip", asset.IP)
		writeKV(w, "host", asset.Host)
		writeKV(w, "source_port", asset.SourcePort)
		writeKV(w, "protocol", asset.Protocol)
		if _, err := fmt.Fprintln(w, "services:"); err != nil {
			return err
		}
		for _, service := range asset.Services {
			if _, err := fmt.Fprintf(w, "%d/%s %s:\n", service.Port, service.Transport, service.Service); err != nil {
				return err
			}
			renderServiceFields(w, service)
		}
		if asset.DeviceInfo != nil {
			if _, err := fmt.Fprintln(w, "device-info:"); err != nil {
				return err
			}
			renderInfoFields(w, *asset.DeviceInfo)
		}
		renderAnswers(w, asset.Answers)
	}
	return nil
}

func renderServiceFields(w io.Writer, service ServiceRecord) {
	writeKV(w, "Name", service.Name)
	writeKV(w, "IPv4", service.IPv4)
	writeKV(w, "IPv6", service.IPv6)
	writeKV(w, "Hostname", service.Hostname)
	writeKV(w, "TTL", service.TTL)
	for _, line := range service.RawTXT {
		fmt.Fprintln(w, line)
	}
}

func renderInfoFields(w io.Writer, info InfoBlock) {
	writeKV(w, "Name", info.Name)
	writeKV(w, "IPv4", info.IPv4)
	writeKV(w, "IPv6", info.IPv6)
	writeKV(w, "Hostname", info.Hostname)
	writeKV(w, "TTL", info.TTL)
	for _, line := range info.RawTXT {
		fmt.Fprintln(w, line)
	}
}

func renderAnswers(w io.Writer, answers map[string][]string) {
	if len(answers) == 0 {
		return
	}
	fmt.Fprintln(w, "answers:")
	keys := make([]string, 0, len(answers))
	for key := range answers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		fmt.Fprintf(w, "%s:\n", key)
		for _, value := range answers[key] {
			fmt.Fprintln(w, value)
		}
	}
}

func writeKV(w io.Writer, key, value string) {
	if value == "" {
		return
	}
	fmt.Fprintf(w, "%s=%s\n", key, value)
}
