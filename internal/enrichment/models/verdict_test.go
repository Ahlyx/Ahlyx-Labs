package models

import (
	"encoding/json"
	"testing"
)

func intPtr(value int) *int          { return &value }
func boolPtr(value bool) *bool       { return &value }
func stringPtr(value string) *string { return &value }

func successfulSources(names ...string) []SourceMetadata {
	sources := make([]SourceMetadata, 0, len(names))
	for _, name := range names {
		sources = append(sources, SourceMetadata{Source: name, Success: true})
	}
	return sources
}

func TestDomainVerdict(t *testing.T) {
	vtAndOTX := successfulSources("virustotal", "alienvault_otx")
	failedOTX := []SourceMetadata{{Source: "virustotal", Success: true}, {Source: "alienvault_otx", Success: false}}

	tests := []struct {
		name    string
		vt      *DomainVTData
		otx     *OTXData
		sources []SourceMetadata
		tier    string
		mal     bool
	}{
		{"no positive evidence", &DomainVTData{MaliciousVotes: intPtr(0)}, &OTXData{PulseCount: intPtr(0)}, vtAndOTX, TierUnknown, false},
		{"minority VirusTotal detections", &DomainVTData{MaliciousVotes: intPtr(2), HarmlessVotes: intPtr(59)}, nil, vtAndOTX, TierReview, false},
		{"OTX pulses alone", &DomainVTData{MaliciousVotes: intPtr(0)}, &OTXData{PulseCount: intPtr(1)}, vtAndOTX, TierReview, false},
		{"strong VirusTotal without corroborating OTX", &DomainVTData{MaliciousVotes: intPtr(40), HarmlessVotes: intPtr(10), SuspiciousVotes: intPtr(2), UndetectedVotes: intPtr(5)}, &OTXData{PulseCount: intPtr(1)}, failedOTX, TierReview, false},
		{"strong VirusTotal and successful OTX", &DomainVTData{MaliciousVotes: intPtr(40), HarmlessVotes: intPtr(10), SuspiciousVotes: intPtr(2), UndetectedVotes: intPtr(5)}, &OTXData{PulseCount: intPtr(2)}, vtAndOTX, TierHigh, true},
		{"positive VT with many undetected votes", &DomainVTData{MaliciousVotes: intPtr(1), HarmlessVotes: intPtr(0), SuspiciousVotes: intPtr(0), UndetectedVotes: intPtr(60)}, &OTXData{PulseCount: intPtr(1)}, vtAndOTX, TierReview, false},
		{"Muse-style OTX signal", &DomainVTData{MaliciousVotes: intPtr(0)}, &OTXData{PulseCount: intPtr(3)}, vtAndOTX, TierReview, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verdict := DomainVerdict(tt.vt, tt.otx, tt.sources)
			if verdict.Tier != tt.tier || verdict.IsMalicious != tt.mal || verdict.Score != nil {
				t.Fatalf("DomainVerdict() = %+v, want tier=%q malicious=%t score=nil", verdict, tt.tier, tt.mal)
			}
		})
	}
}

func TestURLVerdict(t *testing.T) {
	allSources := successfulSources("google_safe_browsing", "urlscan", "virustotal")
	tests := []struct {
		name string
		sb   *SafeBrowsingData
		scan *URLScanData
		vt   *URLVTData
		tier string
		mal  bool
	}{
		{"Safe Browsing unsafe", &SafeBrowsingData{IsSafe: boolPtr(false)}, nil, nil, TierHigh, true},
		{"URLScan malicious", nil, &URLScanData{Malicious: boolPtr(true)}, nil, TierHigh, true},
		{"minority VirusTotal malicious", nil, nil, &URLVTData{MaliciousVotes: intPtr(2), HarmlessVotes: intPtr(59)}, TierReview, false},
		{"positive VT with many undetected votes", nil, nil, &URLVTData{MaliciousVotes: intPtr(1), HarmlessVotes: intPtr(0), SuspiciousVotes: intPtr(0), UndetectedVotes: intPtr(60)}, TierReview, false},
		{"VirusTotal majority", nil, nil, &URLVTData{MaliciousVotes: intPtr(40), HarmlessVotes: intPtr(10), SuspiciousVotes: intPtr(2), UndetectedVotes: intPtr(5)}, TierHigh, true},
		{"VirusTotal suspicious", nil, nil, &URLVTData{MaliciousVotes: intPtr(0), SuspiciousVotes: intPtr(1)}, TierReview, false},
		{"no positive evidence", &SafeBrowsingData{IsSafe: boolPtr(true)}, nil, &URLVTData{MaliciousVotes: intPtr(0), SuspiciousVotes: intPtr(0)}, TierUnknown, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verdict := URLVerdict(tt.sb, tt.scan, tt.vt, allSources)
			if verdict.Tier != tt.tier || verdict.IsMalicious != tt.mal || verdict.Score != nil {
				t.Fatalf("URLVerdict() = %+v, want tier=%q malicious=%t score=nil", verdict, tt.tier, tt.mal)
			}
		})
	}

	failedSafeBrowsing := URLVerdict(&SafeBrowsingData{IsSafe: boolPtr(false)}, nil, nil,
		[]SourceMetadata{{Source: "google_safe_browsing", Success: false}})
	if failedSafeBrowsing.Tier != TierUnknown {
		t.Fatalf("failed Safe Browsing source produced %q instead of unknown", failedSafeBrowsing.Tier)
	}
}

func TestHashVerdict(t *testing.T) {
	sources := successfulSources("malwarebazaar", "virustotal", "circl_hashlookup")
	tests := []struct {
		name string
		vt   *HashVTData
		mb   *MalwareBazaarData
		tier string
		mal  bool
	}{
		{"MalwareBazaar signature", nil, &MalwareBazaarData{Signature: stringPtr("Emotet")}, TierHigh, true},
		{"VirusTotal threat label", &HashVTData{ThreatLabel: stringPtr("trojan")}, nil, TierHigh, true},
		{"minority VirusTotal detections", &HashVTData{MaliciousVotes: intPtr(2), HarmlessVotes: intPtr(59)}, nil, TierReview, false},
		{"positive VT with many undetected votes", &HashVTData{MaliciousVotes: intPtr(1), HarmlessVotes: intPtr(0), SuspiciousVotes: intPtr(0), UndetectedVotes: intPtr(60)}, nil, TierReview, false},
		{"VirusTotal majority", &HashVTData{MaliciousVotes: intPtr(40), HarmlessVotes: intPtr(10), SuspiciousVotes: intPtr(2), UndetectedVotes: intPtr(5)}, nil, TierHigh, true},
		{"no positive evidence", &HashVTData{MaliciousVotes: intPtr(0), SuspiciousVotes: intPtr(0)}, &MalwareBazaarData{}, TierUnknown, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verdict := HashVerdict(tt.vt, tt.mb, &CIRCLData{KnownGood: boolPtr(true)}, sources)
			if verdict.Tier != tt.tier || verdict.IsMalicious != tt.mal || verdict.Score != nil {
				t.Fatalf("HashVerdict() = %+v, want tier=%q malicious=%t score=nil", verdict, tt.tier, tt.mal)
			}
		})
	}

	failedMalwareBazaar := HashVerdict(nil, &MalwareBazaarData{Signature: stringPtr("Emotet")}, nil,
		[]SourceMetadata{{Source: "malwarebazaar", Success: false}})
	if failedMalwareBazaar.Tier != TierUnknown {
		t.Fatalf("failed MalwareBazaar source produced %q instead of unknown", failedMalwareBazaar.Tier)
	}
}

func TestIPVerdictRetainsCompositeScoreAndTier(t *testing.T) {
	for _, tt := range []struct {
		score int
		tier  string
	}{
		{10, TierLow}, {25, TierMedium}, {50, TierHigh}, {80, TierCritical},
	} {
		verdict := IPVerdict(&AbuseData{AbuseScore: intPtr(tt.score)}, nil, false)
		if verdict.Score == nil || *verdict.Score != tt.score || verdict.Tier != tt.tier {
			t.Fatalf("IPVerdict(%d) = %+v, want score=%d tier=%q", tt.score, verdict, tt.score, tt.tier)
		}
		if verdict.IsMalicious != IsMaliciousTier(tt.tier) {
			t.Fatalf("IPVerdict(%d) malicious=%t does not match tier", tt.score, verdict.IsMalicious)
		}
	}
}

func TestVerdictQueryLogValuesPreserveCanonicalTier(t *testing.T) {
	for _, verdict := range []Verdict{
		{Tier: TierUnknown, IsMalicious: false},
		{Tier: TierReview, IsMalicious: false},
		{Tier: TierHigh, IsMalicious: true},
		{Tier: TierCritical, IsMalicious: true},
	} {
		tier, malicious := verdict.QueryLogValues()
		if tier != verdict.Tier || malicious != verdict.IsMalicious {
			t.Fatalf("QueryLogValues(%+v) = (%q, %t)", verdict, tier, malicious)
		}
	}
}

func TestAllEnrichmentResponsesExposeCanonicalVerdict(t *testing.T) {
	verdict := Verdict{Tier: TierReview, Score: nil, IsMalicious: false}
	responses := []interface{}{
		IPResponse{BaseResponse: BaseResponse{Verdict: verdict}},
		DomainResponse{BaseResponse: BaseResponse{Verdict: verdict}},
		URLResponse{BaseResponse: BaseResponse{Verdict: verdict}},
		HashResponse{BaseResponse: BaseResponse{Verdict: verdict}},
	}

	for _, response := range responses {
		data, err := json.Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			Verdict Verdict `json:"verdict"`
		}
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Verdict != verdict {
			t.Fatalf("response %T verdict = %+v, want %+v", response, decoded.Verdict, verdict)
		}
	}
}

func TestIPSignals(t *testing.T) {
	zero, one, many, sixty := 0, 1, 1200, 60
	a := &AbuseData{AbuseScore: &zero, TotalReports: &many}
	v := &VTIPData{MaliciousVotes: &zero, HarmlessVotes: &sixty, SuspiciousVotes: &zero, UndetectedVotes: &zero}
	check := func(a *AbuseData, v *VTIPData, want int, tier string) {
		t.Helper()
		n, s := ScoreIPThreat(a, v, true)
		if n != want || s != tier {
			t.Fatalf("got %d %s, want %d %s", n, s, want, tier)
		}
	}
	check(nil, nil, 0, "unknown")
	check(a, nil, 0, "unknown")
	check(a, v, 0, "no_detections")
	v.SuspiciousVotes = &one
	check(a, v, 0, "review")
	v.SuspiciousVotes = &zero
	v.MaliciousVotes = &one
	check(a, v, 1, "low")
	a.AbuseScore = &sixty
	check(a, v, 37, "medium")
	check(a, nil, 60, "high")
	v.HarmlessVotes = nil
	check(nil, v, 0, "review")
}

func TestCoverage(t *testing.T) {
	z, h := 0, 12
	v := &URLVTData{MaliciousVotes: &z, HarmlessVotes: &h, SuspiciousVotes: &z, UndetectedVotes: &z}
	sb := &SafeBrowsingData{IsSafe: boolPtr(true)}
	sources := []SourceMetadata{{Source: "virustotal", Success: true}, {Source: "google_safe_browsing", Success: true}}
	if URLVerdict(sb, nil, v, sources).Tier != TierNoDetections {
		t.Fatal("passive coverage")
	}
	sources = append(sources, SourceMetadata{Source: "urlscan"})
	if URLVerdict(sb, nil, v, sources).Tier != TierUnknown {
		t.Fatal("failed active coverage")
	}
	if IPVerdict(nil, nil, false).Score != nil {
		t.Fatal("missing score")
	}
	if HashVerdict(nil, &MalwareBazaarData{Found: true}, nil, []SourceMetadata{{Source: "malwarebazaar", Success: true}}).Tier != TierHigh {
		t.Fatal("missing filename")
	}
}
