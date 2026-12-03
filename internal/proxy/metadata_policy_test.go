package proxy

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/config"
	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/supplychain"
)

func TestMetadataDecisions_FileDeadlinesAndUniqueHolds(t *testing.T) {
	now := time.Now().UTC()
	d := newMetadataDecisions(context.Background(), nil, supplychain.NewFilter(config.SupplyChainConfig{Mode: "enforce", MinAgeHours: 24}, nil))
	a := gate.PackageRef{Ecosystem: "pypi", Name: "pkg", Version: "1", Classifier: "a.whl"}
	b := a
	b.Classifier = "b.whl"
	require.False(t, d.Decide(&a, now.Add(-2*time.Hour)))
	require.False(t, d.Decide(&b, now.Add(-time.Hour)))
	b.Version = "2"
	require.False(t, d.Decide(&b, now.Add(-3*time.Hour)))
	events := d.Events(now)
	require.Len(t, events, 2)
	require.Equal(t, now.Add(23*time.Hour), events[0].BlockUntil)
	require.Equal(t, now.Add(21*time.Hour), d.ExpiresAt())
	require.Equal(t, "metadata", events[0].Source)
	require.Equal(t, "BLOCK", events[0].Verdict)
	require.NotEqual(t, events[0].RequestID, events[1].RequestID)
}

func TestMetadataDecisions_AgeModesAndAllowlists(t *testing.T) {
	ref := &gate.PackageRef{Ecosystem: "npm", Name: "pkg", Version: "1"}
	for _, mode := range []string{"off", "dry_run", "enforce"} {
		for _, allowed := range []bool{false, true} {
			for _, missing := range []bool{false, true} {
				entries := []string{}
				if allowed {
					entries = append(entries, "npm/pkg")
				}
				d := newMetadataDecisions(context.Background(), nil, supplychain.NewFilter(config.SupplyChainConfig{Mode: mode, MinAgeHours: 24}, supplychain.NewAllowlist(entries)))
				published := time.Now()
				if missing {
					published = time.Time{}
				}
				want := mode != "enforce" || allowed || missing
				require.Equal(t, want, d.Decide(ref, published))
				if want {
					require.Empty(t, d.Events(time.Now()))
				} else {
					require.Len(t, d.Events(time.Now()), 1)
				}
			}
		}
	}
	d := newMetadataDecisions(context.Background(), denylistPolicy{denied: map[string]bool{"1": true}}, supplychain.NewFilter(config.SupplyChainConfig{Mode: "enforce", MinAgeHours: 24}, nil))
	require.False(t, d.Decide(ref, time.Now()))
	require.Empty(t, d.Events(time.Now()))
}
