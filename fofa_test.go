package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestFOFAClientSearchAll(t *testing.T) {
	var seenPages []string
	var seenQueries []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if query.Get("email") != "user@example.com" {
			t.Fatalf("email = %q", query.Get("email"))
		}
		if query.Get("key") != "secret" {
			t.Fatalf("key = %q", query.Get("key"))
		}
		if query.Get("fields") != defaultFields {
			t.Fatalf("fields = %q", query.Get("fields"))
		}
		decoded, err := base64.StdEncoding.DecodeString(query.Get("qbase64"))
		if err != nil {
			t.Fatalf("invalid qbase64: %v", err)
		}
		seenQueries = append(seenQueries, string(decoded))
		seenPages = append(seenPages, query.Get("page"))

		page, err := strconv.Atoi(query.Get("page"))
		if err != nil {
			t.Fatalf("bad page: %v", err)
		}
		results := [][]interface{}{}
		if page == 1 {
			results = [][]interface{}{
				{"192.0.2.10", "5353", "nas.local", "mdns", "services:\n80/tcp http:\nHostname=nas.local\n"},
				{"192.0.2.11", 5353, "printer.local", "mdns", "services:\n9100/tcp printer:\nHostname=printer.local\n"},
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error":   false,
			"results": results,
		})
	}))
	defer server.Close()

	cfg := Config{
		CIDR:         "192.0.2.0/24",
		FOFAEmail:    "user@example.com",
		FOFAKey:      "secret",
		FOFAEndpoint: server.URL,
		Fields:       defaultFields,
		Limit:        10,
		PageSize:     2,
		MaxPages:     5,
		Timeout:      time.Second,
	}
	client := NewFOFAClient(cfg)
	records, err := client.SearchAll(context.Background())
	if err != nil {
		t.Fatalf("SearchAll returned error: %v", err)
	}
	if got, want := len(records), 2; got != want {
		t.Fatalf("record count = %d, want %d", got, want)
	}
	if got, want := records[1].SourcePort, "5353"; got != want {
		t.Fatalf("numeric source port decoded to %q, want %q", got, want)
	}
	if got, want := seenQueries[0], `protocol="mdns" && ip="192.0.2.0/24"`; got != want {
		t.Fatalf("query = %q, want %q", got, want)
	}
	if got, want := len(seenPages), 2; got != want {
		t.Fatalf("request count = %d, want %d", got, want)
	}
}

func TestFOFAClientAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error":  true,
			"errmsg": "bad credentials",
		})
	}))
	defer server.Close()

	cfg := Config{
		CIDR:         "192.0.2.0/24",
		FOFAEmail:    "user@example.com",
		FOFAKey:      "secret",
		FOFAEndpoint: server.URL,
		Fields:       defaultFields,
		Limit:        1,
		PageSize:     1,
		MaxPages:     1,
		Timeout:      time.Second,
	}
	client := NewFOFAClient(cfg)
	if _, err := client.SearchAll(context.Background()); err == nil {
		t.Fatal("expected FOFA API error")
	}
}
