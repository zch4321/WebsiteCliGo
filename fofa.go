package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type FOFAClient struct {
	endpoint   string
	email      string
	key        string
	fields     string
	query      string
	limit      int
	pageSize   int
	maxPages   int
	httpClient *http.Client
}

func NewFOFAClient(cfg Config) *FOFAClient {
	return &FOFAClient{
		endpoint: cfg.FOFAEndpoint,
		email:    cfg.FOFAEmail,
		key:      cfg.FOFAKey,
		fields:   cfg.Fields,
		query:    BuildFOFAQuery(cfg.CIDR),
		limit:    cfg.Limit,
		pageSize: cfg.PageSize,
		maxPages: cfg.MaxPages,
		httpClient: &http.Client{
			Timeout: cfg.Timeout + 2*time.Second,
		},
	}
}

func BuildFOFAQuery(cidr string) string {
	return fmt.Sprintf(`protocol="mdns" && ip="%s"`, cidr)
}

func (c *FOFAClient) SearchAll(ctx context.Context) ([]RawRecord, error) {
	records := make([]RawRecord, 0, c.limit)
	for page := 1; page <= c.maxPages && len(records) < c.limit; page++ {
		pageRecords, err := c.searchPage(ctx, page)
		if err != nil {
			return nil, err
		}
		for _, record := range pageRecords {
			if len(records) >= c.limit {
				break
			}
			records = append(records, record)
		}
		if len(pageRecords) < c.pageSize {
			break
		}
	}
	return records, nil
}

func (c *FOFAClient) searchPage(ctx context.Context, page int) ([]RawRecord, error) {
	requestURL, err := url.Parse(c.endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid FOFA endpoint: %w", err)
	}

	values := requestURL.Query()
	values.Set("email", c.email)
	values.Set("key", c.key)
	values.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(c.query)))
	values.Set("fields", c.fields)
	values.Set("page", strconv.Itoa(page))
	values.Set("size", strconv.Itoa(c.pageSize))
	requestURL.RawQuery = values.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mdnsmap/1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("FOFA request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("FOFA returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var decoded fofaSearchResponse
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode FOFA response: %w", err)
	}
	if decoded.Error {
		if decoded.ErrMsg == "" {
			decoded.ErrMsg = "unknown FOFA API error"
		}
		return nil, errorsFromFOFA(decoded.ErrMsg)
	}
	return decodeFOFAResults(decoded.Results), nil
}

type fofaSearchResponse struct {
	Error   bool            `json:"error"`
	ErrMsg  string          `json:"errmsg"`
	Results [][]interface{} `json:"results"`
}

func errorsFromFOFA(message string) error {
	return fmt.Errorf("FOFA API error: %s", message)
}

func decodeFOFAResults(results [][]interface{}) []RawRecord {
	records := make([]RawRecord, 0, len(results))
	for _, row := range results {
		records = append(records, RawRecord{
			IP:         cell(row, 0),
			SourcePort: cell(row, 1),
			Host:       cell(row, 2),
			Protocol:   cell(row, 3),
			Banner:     cell(row, 4),
		})
	}
	return records
}

func cell(row []interface{}, index int) string {
	if index >= len(row) {
		return ""
	}
	switch value := row[index].(type) {
	case string:
		return value
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(value)
	case nil:
		return ""
	default:
		return fmt.Sprint(value)
	}
}
