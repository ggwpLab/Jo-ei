package lookup_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/lookup"
)

type lookupStore struct {
	ref   gate.PackageRef
	event gate.Event
	found bool
	err   error
	calls int
}

func (s *lookupStore) Latest(_ context.Context, ref gate.PackageRef) (gate.Event, bool, error) {
	s.ref = ref
	s.calls++
	return s.event, s.found, s.err
}

func TestLookup_NormalizesWithoutAuthorization(t *testing.T) {
	for _, tc := range []struct{ query, eco, name, version string }{
		{"ecosystem=pypi&name=My_Pkg.Test&version=1.0", "pypi", "my-pkg-test", "1.0"},
		{"ecosystem=yarn&name=%40scope%2Fpkg&version=2", "npm", "@scope/pkg", "2"},
		{"ecosystem=go&name=example.com%2F!azure%2Fpkg&version=v1.0.0", "go", "example.com/Azure/pkg", "v1.0.0"},
		{"ecosystem=go&name=example.com%2FAzure%2Fpkg&version=v1.0.0", "go", "example.com/Azure/pkg", "v1.0.0"},
	} {
		s := &lookupStore{}
		h := lookup.NewHandler(s, zerolog.Nop())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/lookup/api/result?"+tc.query, nil))
		require.Equal(t, 200, w.Code)
		require.JSONEq(t, `{"found":false}`, w.Body.String())
		require.Equal(t, gate.PackageRef{Ecosystem: tc.eco, Name: tc.name, Version: tc.version}, s.ref)
	}
}

func TestLookup_ReadFailureIsNotMissing(t *testing.T) {
	s := &lookupStore{err: errors.New("private database /secret/state.db")}
	h := lookup.NewHandler(s, zerolog.Nop())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/lookup/api/result?ecosystem=npm&name=pkg&version=1", nil))
	require.Equal(t, 503, w.Code)
	require.JSONEq(t, `{"error":"lookup_unavailable"}`, w.Body.String())
	require.NotContains(t, w.Body.String(), "secret")
}

func TestLookup_RejectsInvalidInputs(t *testing.T) {
	for _, query := range []string{"", "ecosystem=unknown&name=pkg&version=1", "ecosystem=npm&version=1", "ecosystem=npm&name=pkg", "ecosystem=npm&name=pkg%00bad&version=1"} {
		s := &lookupStore{}
		w := httptest.NewRecorder()
		lookup.NewHandler(s, zerolog.Nop()).ServeHTTP(w, httptest.NewRequest("GET", "/lookup/api/result?"+query, nil))
		require.Equal(t, 400, w.Code)
		require.Zero(t, s.calls)
	}
}

func TestLookup_ReturnsDiagnosticFields(t *testing.T) {
	s := &lookupStore{found: true, event: gate.Event{RequestID: "diagnostic-id", Time: time.Now(), Ecosystem: "npm", Package: "pkg", Version: "1", Verdict: "BLOCK", Gate: "cve", Reason: "cve_found", Source: "metadata", CVEs: []gate.CVEFinding{{ID: "CVE-2026-1", Score: 9.8, ScoreKnown: true, Summary: "finding"}, {ID: "zero", ScoreKnown: true}, {ID: "unknown"}}}}
	w := httptest.NewRecorder()
	lookup.NewHandler(s, zerolog.Nop()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/lookup/api/result?ecosystem=npm&name=pkg&version=1", nil))
	require.Equal(t, 200, w.Code)
	require.Contains(t, w.Body.String(), `"cvss":9.8`)
	require.Contains(t, w.Body.String(), `"cvss":0`)
	require.Contains(t, w.Body.String(), `"cvss":null`)
	require.Contains(t, w.Body.String(), `"source":"metadata"`)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
}

func TestLookup_ReturnsRequestedDockerDigest(t *testing.T) {
	s := &lookupStore{found: true, event: gate.Event{Ecosystem: "docker", Package: "library/test", Version: "3.21", RequestedVersion: "sha256:amd", Verdict: "BLOCK"}}
	w := httptest.NewRecorder()
	lookup.NewHandler(s, zerolog.Nop()).ServeHTTP(w, httptest.NewRequest("GET", "/lookup/api/result?ecosystem=docker&name=library%2Ftest&version=sha256%3Aamd", nil))
	require.Equal(t, 200, w.Code)
	require.Contains(t, w.Body.String(), `"requested_ver":"sha256:amd"`)
	require.Contains(t, w.Body.String(), `"ver":"3.21"`)
	require.Equal(t, "sha256:amd", s.ref.Version)
}
