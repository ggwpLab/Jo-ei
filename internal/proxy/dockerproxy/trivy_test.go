package dockerproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/gate"
)

func TestTrivyScore_MissingInvalidAndRealZero(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		score float64
		known bool
	}{
		{`{}`, 0, false}, {`{"nvd":{"V3Score":null}}`, 0, false}, {`{"nvd":{"V3Score":0}}`, 0, true},
		{`{"nvd":{"V3Score":11,"V2Score":-1}}`, 0, false}, {`{"nvd":{"V3Score":"invalid"}}`, 0, false},
		{`{"nvd":{"V3Score":7.5},"ghsa":{"V3Score":9.8,"V4Score":9.1}}`, 9.8, true},
	} {
		var values map[string]json.RawMessage
		if err := json.Unmarshal([]byte(tc.raw), &values); err != nil {
			t.Fatal(err)
		}
		score, known := trivyScore(values)
		if score != tc.score || known != tc.known {
			t.Errorf("%s: %v/%t, want %v/%t", tc.raw, score, known, tc.score, tc.known)
		}
	}
}

const trivyJSONFixture = `{
  "Results": [
    {"Target":"alpine","Vulnerabilities":[
      {"VulnerabilityID":"CVE-2021-1","PkgName":"openssl","Severity":"HIGH","Title":"bad","CVSS":{"nvd":{"V2Score":7.5},"ghsa":{"V3Score":9.8}}},
      {"VulnerabilityID":"CVE-2021-2","PkgName":"musl","Severity":"MEDIUM","Title":"meh"}
    ]},
    {"Target":"node-pkgs","Vulnerabilities":null}
  ]
}`

func TestTrivyScannerParsesFindings(t *testing.T) {
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "trivy" {
			t.Fatalf("expected trivy, got %q", name)
		}
		return []byte(trivyJSONFixture), nil
	}
	s := NewTrivyScannerWithRunner("http://trivy:4954", "vuln,secret", 30*time.Second, run)
	res, err := s.ScanImage(context.Background(), "registry-1.docker.io/library/alpine@sha256:x")
	if err != nil {
		t.Fatalf("ScanImage: %v", err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(res.Findings))
	}
	if res.Findings[0].ID != "CVE-2021-1" || res.Findings[0].Severity != gate.SeverityHigh {
		t.Errorf("finding[0] = %+v", res.Findings[0])
	}
	if res.Findings[0].Score != 9.8 {
		t.Errorf("CVSS score=%v, want 9.8", res.Findings[0].Score)
	}
}

func TestTrivyScannerSecretOnly(t *testing.T) {
	run := func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`{"Results":[{"Secrets":[{"RuleID":"example","Severity":"HIGH","Title":"Example key","Match":"private text"}]}]}`), nil
	}
	s := NewTrivyScannerWithRunner("http://trivy:4954", "", time.Second, run)
	res, err := s.ScanImage(t.Context(), "example/app@sha256:x")
	want := gate.CVEFinding{ID: "example", Severity: gate.SeverityHigh, Summary: "Example key"}
	require.NoError(t, err)
	require.Equal(t, []gate.CVEFinding{want}, res.Findings)
}

func TestTrivyScannerFailClosedOnError(t *testing.T) {
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return nil, errors.New("trivy boom")
	}
	s := NewTrivyScannerWithRunner("http://trivy:4954", "vuln", time.Second, run)
	if _, err := s.ScanImage(context.Background(), "x@sha256:y"); err == nil {
		t.Fatal("expected error from failing trivy run")
	}
}

func TestTrivyProbeHitsHealthz(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	s := NewTrivyScanner(srv.URL, "vuln", time.Second)
	if err := s.Probe(context.Background()); err != nil {
		t.Fatalf("Probe against healthy server: %v", err)
	}
	if gotPath != "/healthz" {
		t.Errorf("probed path = %q, want /healthz", gotPath)
	}
}

func TestTrivyProbeFailsOnNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	s := NewTrivyScanner(srv.URL, "vuln", time.Second)
	if err := s.Probe(context.Background()); err == nil {
		t.Fatal("Probe should fail when the server returns 503")
	}
}
