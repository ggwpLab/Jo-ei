package scanner

import (
	"strconv"
	"strings"

	cvss20 "github.com/pandatix/go-cvss/20"
	cvss30 "github.com/pandatix/go-cvss/30"
	cvss31 "github.com/pandatix/go-cvss/31"
	cvss40 "github.com/pandatix/go-cvss/40"

	"github.com/ggwpLab/Jo-ei/internal/gate"
)

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

func osvScore(entries []osvSeverity) (float64, bool) {
	best, known := 0.0, false
	for _, entry := range entries {
		if entry.Type != "CVSS_V2" && entry.Type != "CVSS_V3" && entry.Type != "CVSS_V4" {
			continue
		}
		score, ok := cvssBaseScore(entry.Score)
		if ok && (!known || score > best) {
			best, known = score, true
		}
	}
	return best, known
}

func cvssBaseScore(vector string) (float64, bool) {
	if score, err := strconv.ParseFloat(vector, 64); err == nil {
		valid := (gate.CVEFinding{Score: score, ScoreKnown: true}).CVSS() != nil
		return score, valid
	}
	switch {
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		value, err := cvss30.ParseVector(vector)
		if err == nil {
			return value.BaseScore(), true
		}
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		value, err := cvss31.ParseVector(vector)
		if err == nil {
			return value.BaseScore(), true
		}
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		value, err := cvss40.ParseVector(vector)
		if err != nil {
			return 0, false
		}
		// Threat/environmental metrics must not change the displayed base score.
		for _, metric := range []string{"E", "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA"} {
			if err := value.Set(metric, "X"); err != nil {
				return 0, false
			}
		}
		return value.Score(), true
	default:
		value, err := cvss20.ParseVector(strings.TrimPrefix(vector, "CVSS:2.0/"))
		if err == nil {
			return value.BaseScore(), true
		}
	}
	return 0, false
}
