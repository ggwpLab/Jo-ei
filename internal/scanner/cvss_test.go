package scanner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCVSSBaseScore(t *testing.T) {
	for _, tc := range []struct {
		vector string
		score  float64
		known  bool
	}{
		{"AV:N/AC:L/Au:N/C:C/I:C/A:C", 10, true},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, true},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10, true},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U", 10, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, true},
		{"0", 0, true}, {"8.2", 8.2, true}, {"", 0, false}, {"-1", 0, false}, {"11", 0, false}, {"NaN", 0, false}, {"+Inf", 0, false}, {"CVSS:3.1/bad", 0, false},
	} {
		t.Run(tc.vector, func(t *testing.T) {
			score, known := cvssBaseScore(tc.vector)
			require.Equal(t, tc.known, known)
			if known {
				require.Equal(t, tc.score, score)
			}
		})
	}
}

func TestOSVScore_SelectsHighestValidAssessment(t *testing.T) {
	score, known := osvScore([]osvSeverity{{Type: "CVSS_V3", Score: "7.2"}, {Type: "CVSS_V3", Score: "invalid"}, {Type: "CVSS_V4", Score: "9.4"}, {Type: "EPSS", Score: "10"}})
	require.True(t, known)
	require.Equal(t, 9.4, score)
}
