package services

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Ahlyx/Ahlyx-Labs/internal/enrichment/models"
)

const (
	urlscanSubmitURL = "https://urlscan.io/api/v1/scan/"
	urlscanResultURL = "https://urlscan.io/api/v1/result/"
)

// URLScanJobs belongs to one handler configuration. Keep scan identifiers
// server-side and retain only a digest of the requested URL.
type URLScanJobs struct{ jobs sync.Map }

type urlScanJob struct {
	mu     sync.Mutex
	uuid   string
	next   time.Time
	done   bool
	result *models.URLScanData
	meta   models.SourceMetadata
}

// Fetch performs at most one HTTP call per opted-in request. The server's
// write timeout is already as short as URLScan's recommended initial wait.
func (jobs *URLScanJobs) Fetch(ctx context.Context, apiKey, targetURL, visibility string) (*models.URLScanData, models.SourceMetadata) {
	meta := models.SourceMetadata{Source: "urlscan", RetrievedAt: time.Now().UTC()}
	if apiKey == "" {
		meta.Error = ptr("provider not configured")
		return nil, meta
	}
	key := sha256.Sum256([]byte(targetURL))
	value, loaded := jobs.jobs.LoadOrStore(key, &urlScanJob{})
	job := value.(*urlScanJob)
	if !loaded {
		time.AfterFunc(15*time.Minute, func() { jobs.jobs.CompareAndDelete(key, job) })
	}
	meta.Outcome = "pending"
	if !job.mu.TryLock() {
		return nil, meta
	}
	defer job.mu.Unlock()
	if job.done {
		return job.result, job.meta
	}
	if time.Now().Before(job.next) {
		return nil, meta
	}

	ctx, cancel := context.WithTimeout(ctx, httpClient.Timeout)
	defer cancel()
	select {
	case sem <- struct{}{}:
		defer releaseSem()
	case <-ctx.Done():
		meta.Outcome = ""
		meta.Error = ptr("URLScan request cancelled or timed out")
		return nil, meta
	}
	meta.Outcome = ""
	if job.uuid == "" {
		job.uuid, meta = submitURLScan(ctx, apiKey, targetURL, visibility, meta)
		if job.uuid != "" {
			job.next = time.Now().Add(30 * time.Second)
			meta.Outcome = "pending"
			return nil, meta
		}
	} else {
		job.result, meta = urlScanResult(ctx, apiKey, job.uuid, meta)
		if meta.Outcome == "pending" {
			job.next = time.Now().Add(5 * time.Second)
			return nil, meta
		}
	}
	// Retain terminal failures as well, including 401/403, to avoid
	// resubmitting while concurrent requests finish building their responses.
	job.done = true
	job.meta = meta
	return job.result, meta
}

func submitURLScan(ctx context.Context, apiKey, targetURL, visibility string, meta models.SourceMetadata) (string, models.SourceMetadata) {
	// Submit scan
	payload, err := urlscanPayload(targetURL, visibility)
	if err != nil {
		meta.Error = ptr("URLScan active submission is not configured safely")
		return "", meta
	}

	submitReq, err := http.NewRequestWithContext(ctx, http.MethodPost, urlscanSubmitURL, bytes.NewReader(payload))
	if err != nil {
		meta.Error = ptr("provider request or response failed")
		return "", meta
	}
	submitReq.Header.Set("API-Key", apiKey)
	submitReq.Header.Set("Content-Type", "application/json")

	submitResp, err := httpClient.Do(submitReq)
	if err != nil {
		meta.Error = ptr("provider request or response failed")
		return "", meta
	}
	defer submitResp.Body.Close()

	if submitResp.StatusCode < 200 || submitResp.StatusCode >= 300 {
		meta.Error = ptr(fmt.Sprintf("HTTP %d", submitResp.StatusCode))
		return "", meta
	}
	submitBody, err := io.ReadAll(submitResp.Body)
	if err != nil {
		meta.Error = ptr("provider request or response failed")
		return "", meta
	}

	var submitData struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(submitBody, &submitData); err != nil || submitData.UUID == "" {
		errMsg := "no scan UUID returned"
		if err != nil {
			errMsg = "provider request or response failed"
		}
		meta.Error = ptr(errMsg)
		return "", meta
	}

	return submitData.UUID, meta
}

func urlScanResult(ctx context.Context, apiKey, uuid string, meta models.SourceMetadata) (*models.URLScanData, models.SourceMetadata) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlscanResultURL+uuid+"/", nil)
	if err != nil {
		meta.Error = ptr("invalid result request")
		return nil, meta
	}
	req.Header.Set("API-Key", apiKey)
	resp, err := httpClient.Do(req)
	if err != nil {
		meta.Error = ptr("result request failed")
		return nil, meta
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusAccepted:
		meta.Outcome = "pending"
		return nil, meta
	case http.StatusOK:
	default:
		meta.Error = ptr(fmt.Sprintf("HTTP %d", resp.StatusCode))
		return nil, meta
	}
	var raw struct {
		Verdicts struct {
			Overall struct {
				Malicious *bool `json:"malicious"`
				Score     *int  `json:"score"`
			} `json:"overall"`
			URLScan struct {
				Categories []string `json:"categories"`
			} `json:"urlscan"`
		} `json:"verdicts"`
		Task struct {
			ScreenshotURL *string `json:"screenshotURL"`
		} `json:"task"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		meta.Error = ptr("provider request or response failed")
		return nil, meta
	}

	if raw.Verdicts.Overall.Malicious == nil {
		meta.Error = ptr("missing scan verdict")
		return nil, meta
	}
	verdict := "no detection"
	if *raw.Verdicts.Overall.Malicious {
		verdict = "malicious"
	}

	cats := raw.Verdicts.URLScan.Categories
	if cats == nil {
		cats = []string{}
	}

	meta.Success = true
	return &models.URLScanData{
		Verdict:       ptr(verdict),
		Score:         raw.Verdicts.Overall.Score,
		Malicious:     raw.Verdicts.Overall.Malicious,
		Categories:    cats,
		ScreenshotURL: raw.Task.ScreenshotURL,
	}, meta
}

func urlscanPayload(targetURL, visibility string) ([]byte, error) {
	if visibility != "unlisted" && visibility != "private" {
		return nil, fmt.Errorf("unsafe URLScan visibility")
	}
	return json.Marshal(map[string]string{"url": targetURL, "visibility": visibility})
}
