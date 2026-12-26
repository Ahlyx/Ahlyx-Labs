package services

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProviderFailures(t *testing.T) {
	old := httpClient
	defer func() { httpClient = old }()
	calls, status, body := 0, 200, `{"query_status":"hash_not_found"}`
	httpClient = &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() == malwareBazaarURL {
			if r.Header.Get("Auth-Key") != "fake-secret" || r.Method != "POST" || r.FormValue("query") != "get_info" || r.FormValue("hash") != "abc" {
				t.Fatal("incorrect authentication or form")
			}
		}
		if status == 0 {
			return nil, context.DeadlineExceeded
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	d, m := FetchMalwareBazaar(" ", "abc")
	if calls != 0 || d != nil || m.Success || m.Error == nil {
		t.Fatal("missing credential")
	}
	d, m = FetchMalwareBazaar("fake-secret", "abc")
	if !m.Success || d == nil || d.Found {
		t.Fatal("no record")
	}
	body = `{"query_status":"ok","data":[{"sha256_hash":"abc"}]}`
	d, m = FetchMalwareBazaar("fake-secret", "abc")
	if !m.Success || d == nil || !d.Found {
		t.Fatal("match without filename")
	}
	body = `{"query_status":"fake-secret"}`
	for _, status = range []int{200, 401, 0} {
		d, m = FetchMalwareBazaar("fake-secret", "abc")
		if m.Success || d != nil || m.Error == nil || strings.Contains(*m.Error, "fake-secret") {
			t.Fatal("unsafe failure")
		}
	}
	_, m = FetchSafeBrowsing("fake-secret", "https://example.org")
	if m.Success || m.Error == nil || strings.Contains(*m.Error, "fake-secret") {
		t.Fatal("unsafe timeout")
	}
	status = 404
	_, m = FetchVirusTotalHash("key", "abc")
	if !m.Success || m.Outcome != "not_found" {
		t.Fatal("unknown hash")
	}
	status, body = 200, "null"
	if d, m := FetchSafeBrowsing("key", "https://example.org"); m.Success || d != nil {
		t.Fatal("null treated as safe")
	}
	body = "{}"
	if d, m := FetchSafeBrowsing("key", "https://example.org"); !m.Success || d == nil || !*d.IsSafe {
		t.Fatal("valid no match")
	}

	a, m := FetchAbuseIPDB("key", "1.1.1.1")
	if m.Success || a != nil {
		t.Fatal("missing score defaulted to zero")
	}
}
