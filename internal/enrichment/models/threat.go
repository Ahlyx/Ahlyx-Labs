package models

// IPThreatTiers, weakest to strongest.
const (
	TierClean        = "clean" // Legacy wire value.
	TierReview       = "review"
	TierUnknown      = "unknown"
	TierNoDetections = "no_detections"
	TierLow          = "low"
	TierMedium       = "medium"
	TierHigh         = "high"
	TierCritical     = "critical"
)

// ScoreIPThreat retains the historical blend as a triage heuristic only.
// Report volume and Tor membership are context, not independent detections.
func ScoreIPThreat(abuse *AbuseData, vt *VTIPData, _ bool) (int, string) {
	var abuseComponent, vtComponent float64
	haveAbuse := abuse != nil && abuse.AbuseScore != nil && *abuse.AbuseScore >= 0 && *abuse.AbuseScore <= 100
	haveVT := false

	if haveAbuse {
		abuseComponent = float64(*abuse.AbuseScore)
	}

	if vt != nil && validCounts(vt.MaliciousVotes, vt.HarmlessVotes, vt.SuspiciousVotes, vt.UndetectedVotes) {
		total := *vt.MaliciousVotes + *vt.HarmlessVotes + *vt.SuspiciousVotes + *vt.UndetectedVotes
		if total > 0 && (*vt.MaliciousVotes > 0 || *vt.HarmlessVotes > 0) {
			haveVT = true
			vtComponent = float64(*vt.MaliciousVotes) / float64(total) * 100
		}
	}

	var score float64
	switch {
	case haveAbuse && haveVT:
		score = 0.6*abuseComponent + 0.4*vtComponent
	case haveAbuse:
		score = abuseComponent
	case haveVT:
		score = vtComponent
	default:
		if vt != nil && (positive(vt.MaliciousVotes) || positive(vt.SuspiciousVotes)) {
			return 0, TierReview
		}
		return 0, TierUnknown
	}
	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}

	rounded := int(score + 0.5)

	var tier string
	switch {
	case rounded >= 80:
		tier = TierCritical
	case rounded >= 50:
		tier = TierHigh
	case rounded >= 25:
		tier = TierMedium
	case score > 0:
		tier = TierLow
	default:
		tier = TierUnknown
		if haveAbuse && haveVT {
			tier = TierNoDetections
		}
		if vt != nil && (positive(vt.MaliciousVotes) || positive(vt.SuspiciousVotes)) {
			tier = TierReview
		}
	}

	return rounded, tier
}
