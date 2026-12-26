package services

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestURLScanPayloadUsesNonPublicVisibility(t *testing.T) {
	payload, err := urlscanPayload("https://example.com", "unlisted")
	if err != nil {
		t.Fatalf("urlscanPayload() error = %v", err)
	}
	var values map[string]string
	if err := json.Unmarshal(payload, &values); err != nil {
		t.Fatal(err)
	}
	if values["visibility"] != "unlisted" {
		t.Fatalf("visibility = %q", values["visibility"])
	}
	if _, err := urlscanPayload("https://example.com", "public"); err == nil {
		t.Fatal("public URLScan visibility was accepted")
	}
}

func TestURLScanRetrieval(t *testing.T) {
	for _, status := range []int{200, 401, 403, 410} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				old := httpClient
				defer func() { httpClient = old }()
				calls := 0
				httpClient = &http.Client{Timeout: 10 * time.Second, Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					if r.Header.Get("API-Key") != "test-only" {
						t.Fatal("missing authentication")
					}
					code, body := 200, `{"uuid":"scan-id"}`
					if calls == 1 {
						if r.Method != "POST" || r.URL.String() != urlscanSubmitURL {
							t.Fatal("expected submission")
						}
					} else {
						if r.Method != "GET" || r.URL.String() != urlscanResultURL+"scan-id/" {
							t.Fatal("expected result retrieval")
						}
						code, body = status, `{"verdicts":{"overall":{"malicious":true}}}`
						if status == 200 && calls == 2 {
							code = 404
						}
					}
					return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
				})}
				var jobs URLScanJobs
				fetch := func(wantCalls int, wantOutcome string) {
					result, meta := jobs.Fetch(t.Context(), "test-only", "https://example.org", "private")
					if calls != wantCalls || meta.Outcome != wantOutcome {
						t.Fatalf("calls=%d outcome=%q", calls, meta.Outcome)
					}
					switch {
					case wantOutcome == "pending":
						if meta.Success || meta.Error != nil || result != nil {
							t.Fatal("pending treated as final")
						}
					case status == 200:
						if !meta.Success || result == nil || result.Malicious == nil || !*result.Malicious {
							t.Fatal("missing verdict")
						}
					default:
						if meta.Success || result != nil || meta.Error == nil || *meta.Error != fmt.Sprintf("HTTP %d", status) {
							t.Fatal("unexpected terminal error")
						}
					}
				}
				fetch(1, "pending")
				time.Sleep(29 * time.Second)
				fetch(1, "pending")
				time.Sleep(time.Second)
				if status == 200 {
					fetch(2, "pending")
					time.Sleep(4 * time.Second)
					fetch(2, "pending")
					time.Sleep(time.Second)
					fetch(3, "")
				} else {
					fetch(2, "")
					time.Sleep(30 * time.Second)
					fetch(2, "")
				}
			})
		})
	}
}
