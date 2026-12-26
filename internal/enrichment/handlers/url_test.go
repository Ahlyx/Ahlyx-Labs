package handlers

import "testing"

func TestSeparateURLModes(t *testing.T) {
	const target = "https://example.org"
	if urlCacheKey(target, true) == urlCacheKey(target, false) {
		t.Fatal("shared cache entry")
	}
}
