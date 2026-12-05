package gate_test

import (
	"testing"

	"github.com/ggwpLab/Jo-ei/internal/gate"
)

func TestEventRecordable(t *testing.T) {
	for _, tc := range []struct {
		verdict string
		status  int
		want    bool
	}{{"ERROR", 404, false}, {"ERROR", 429, false}, {"ERROR", 502, true}, {"ERROR", 503, true}, {"BLOCK", 403, true}, {"PASS", 200, true}} {
		if got := (gate.Event{Verdict: tc.verdict, HTTPStatus: tc.status}).Recordable(); got != tc.want {
			t.Errorf("%s/%d: Recordable=%t, want %t", tc.verdict, tc.status, got, tc.want)
		}
	}
}
