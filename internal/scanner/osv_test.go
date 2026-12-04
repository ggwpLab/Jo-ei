package scanner_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/scanner"
)

// newMockOSV builds an httptest.Server that serves canned OSV responses.
// responses maps "Ecosystem/name@version" → OSV JSON response body string.
func newMockOSV(t *testing.T, responses map[string]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/v1/query", r.URL.Path)

		var req struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Version string `json:"version"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))

		key := req.Package.Ecosystem + "/" + req.Package.Name + "@" + req.Version
		body, ok := responses[key]
		if !ok {
			body = `{"vulns":[]}`
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(body))
	}))
}

func TestOSVScanner_CleanPackage(t *testing.T) {
	srv := newMockOSV(t, map[string]string{
		"PyPI/requests@2.31.0": `{"vulns":[]}`,
	})
	defer srv.Close()

	sc := scanner.NewOSVScanner(srv.URL, time.Minute)
	result, err := sc.Scan(context.Background(), &gate.PackageRef{
		Ecosystem: "pypi", Name: "requests", Version: "2.31.0",
	})
	require.NoError(t, err)
	assert.True(t, result.Clean)
	assert.Empty(t, result.Findings)
}

func TestOSVScanner_CVSSScore(t *testing.T) {
	srv := newMockOSV(t, map[string]string{"PyPI/pkg@1": `{"vulns":[{"id":"CVE-2026-1234","database_specific":{"severity":"HIGH"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]}`})
	defer srv.Close()
	sc := scanner.NewOSVScanner(srv.URL, time.Minute)
	defer sc.Close()
	result, err := sc.Scan(context.Background(), &gate.PackageRef{Ecosystem: "pypi", Name: "pkg", Version: "1"})
	require.NoError(t, err)
	require.Len(t, result.Findings, 1)
	require.Equal(t, 9.8, result.Findings[0].Score)
	require.Equal(t, gate.SeverityHigh, result.Findings[0].Severity)
}

func TestOSVScanner_PackageSpecificCVSS(t *testing.T) {
	srv := newMockOSV(t, map[string]string{"PyPI/pkg@1": `{"vulns":[{"id":"CVE-2026-1234","severity":[{"type":"CVSS_V3","score":"7.5"}],"affected":[{"package":{"ecosystem":"PyPI","name":"other"},"severity":[{"type":"CVSS_V3","score":"10"}]},{"package":{"ecosystem":"PyPI","name":"pkg"},"severity":[{"type":"CVSS_V3","score":"8.8"}]}]}]}`})
	defer srv.Close()
	sc := scanner.NewOSVScanner(srv.URL, time.Minute)
	defer sc.Close()
	result, err := sc.Scan(context.Background(), &gate.PackageRef{Ecosystem: "pypi", Name: "pkg", Version: "1"})
	require.NoError(t, err)
	require.Len(t, result.Findings, 1)
	require.True(t, result.Findings[0].ScoreKnown)
	require.Equal(t, 8.8, result.Findings[0].Score)
}

func TestOSVScanner_CriticalCVE(t *testing.T) {
	srv := newMockOSV(t, map[string]string{
		"PyPI/requests@2.28.0": `{
			"vulns": [{
				"id": "GHSA-9wx4-h78v-vm56",
				"aliases": ["CVE-2024-35195"],
				"summary": "RCE in requests",
				"database_specific": {"severity": "CRITICAL"}
			}]
		}`,
	})
	defer srv.Close()

	sc := scanner.NewOSVScanner(srv.URL, time.Minute)
	result, err := sc.Scan(context.Background(), &gate.PackageRef{
		Ecosystem: "pypi", Name: "requests", Version: "2.28.0",
	})
	require.NoError(t, err)
	assert.False(t, result.Clean)
	require.Len(t, result.Findings, 1)
	assert.Equal(t, "CVE-2024-35195", result.Findings[0].ID)
	assert.Equal(t, gate.SeverityCritical, result.Findings[0].Severity)
	assert.Equal(t, "RCE in requests", result.Findings[0].Summary)
}

func TestOSVScanner_ModerateIsMedium(t *testing.T) {
	srv := newMockOSV(t, map[string]string{
		"PyPI/flask@2.0.0": `{
			"vulns": [{
				"id": "PYSEC-2024-001",
				"aliases": [],
				"summary": "XSS in flask",
				"database_specific": {"severity": "MODERATE"}
			}]
		}`,
	})
	defer srv.Close()

	sc := scanner.NewOSVScanner(srv.URL, time.Minute)
	result, err := sc.Scan(context.Background(), &gate.PackageRef{
		Ecosystem: "pypi", Name: "flask", Version: "2.0.0",
	})
	require.NoError(t, err)
	assert.False(t, result.Clean)
	assert.Equal(t, gate.SeverityMedium, result.Findings[0].Severity)
	// When no CVE alias, should use the PYSEC id
	assert.Equal(t, "PYSEC-2024-001", result.Findings[0].ID)
}

func TestOSVScanner_CacheExpires(t *testing.T) {
	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Write([]byte(`{"vulns":[]}`))
	}))
	defer srv.Close()

	sc := scanner.NewOSVScanner(srv.URL, 10*time.Millisecond) // very short TTL
	ref := &gate.PackageRef{Ecosystem: "pypi", Name: "pillow", Version: "9.0.0"}

	_, err := sc.Scan(context.Background(), ref)
	require.NoError(t, err)

	time.Sleep(20 * time.Millisecond) // cache expired

	_, err = sc.Scan(context.Background(), ref)
	require.NoError(t, err)

	assert.Equal(t, 2, callCount, "expired cache should trigger new upstream call")
}

func TestOSVScanner_APIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	sc := scanner.NewOSVScanner(srv.URL, time.Minute)
	_, err := sc.Scan(context.Background(), &gate.PackageRef{
		Ecosystem: "pypi", Name: "broken", Version: "1.0.0",
	})
	require.Error(t, err)
}

func TestOSVScanner_RubyGemsStripsPlatformSuffix(t *testing.T) {
	srv := newMockOSV(t, map[string]string{
		"RubyGems/nokogiri@1.15.0": `{
			"vulns": [{
				"id": "GHSA-xxxx",
				"aliases": ["CVE-2023-0001"],
				"summary": "vuln in nokogiri",
				"database_specific": {"severity": "HIGH"}
			}]
		}`,
	})
	defer srv.Close()

	sc := scanner.NewOSVScanner(srv.URL, time.Minute)
	result, err := sc.Scan(context.Background(), &gate.PackageRef{
		Ecosystem: "rubygems", Name: "nokogiri", Version: "1.15.0-x86_64-linux",
	})
	require.NoError(t, err)
	require.False(t, result.Clean)
	require.Len(t, result.Findings, 1)
	assert.Equal(t, "CVE-2023-0001", result.Findings[0].ID)
}

func TestOSVScanner_EcosystemMapping(t *testing.T) {
	var capturedEcosystem string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		capturedEcosystem = req.Package.Ecosystem
		w.Write([]byte(`{"vulns":[]}`))
	}))
	defer srv.Close()

	sc := scanner.NewOSVScanner(srv.URL, time.Minute)

	cases := []struct{ ecosystem, want string }{
		{"pypi", "PyPI"},
		{"npm", "npm"},
		{"maven", "Maven"},
		{"go", "Go"},
		{"rubygems", "RubyGems"},
	}
	for _, c := range cases {
		sc.Scan(context.Background(), &gate.PackageRef{Ecosystem: c.ecosystem, Name: "x", Version: "1.0.0"})
		assert.Equal(t, c.want, capturedEcosystem, "ecosystem %q", c.ecosystem)
	}
}

func TestOSVHealth_NoTrafficUnknown(t *testing.T) {
	s := scanner.NewOSVScanner("https://api.osv.dev", time.Hour)
	defer s.Close()
	h := s.Health()
	assert.False(t, h.HasData)
}

func TestOSVHealth_AfterSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"vulns":[]}`))
	}))
	defer srv.Close()
	s := scanner.NewOSVScanner(srv.URL, time.Hour)
	defer s.Close()
	_, err := s.Scan(context.Background(), &gate.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"})
	require.NoError(t, err)
	h := s.Health()
	assert.True(t, h.HasData)
	assert.True(t, h.OK)
}

func TestOSVHealth_AfterError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	s := scanner.NewOSVScanner(srv.URL, time.Hour)
	defer s.Close()
	_, _ = s.Scan(context.Background(), &gate.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"})
	h := s.Health()
	assert.True(t, h.HasData)
	assert.False(t, h.OK)
}

func TestOSVHealth_CacheHitDoesNotUpdate(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Write([]byte(`{"vulns":[]}`))
	}))
	defer srv.Close()
	s := scanner.NewOSVScanner(srv.URL, time.Hour)
	defer s.Close()

	ref := &gate.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"}
	_, err := s.Scan(context.Background(), ref)
	require.NoError(t, err)
	first := s.Health()
	require.True(t, first.HasData)

	// Second Scan is a cache hit (same ref) — must not hit the network and must
	// not change the recorded health sample.
	_, err = s.Scan(context.Background(), ref)
	require.NoError(t, err)
	require.Equal(t, 1, calls, "second Scan should be served from cache")
	assert.Equal(t, first, s.Health(), "cache hit must not update health")
}

// countingTransport counts the requests that pass through it.
type countingTransport struct{ n atomic.Int32 }

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return http.DefaultTransport.RoundTrip(r)
}

// OSV lookups must go through the client the proxy hands in (the shared
// upstream transport carrying tls.ca_files and the rate limits), not a private
// default one.
func TestOSV_UsesGivenClient(t *testing.T) {
	srv := newMockOSV(t, map[string]string{"PyPI/requests@2.31.0": `{"vulns":[]}`})
	defer srv.Close()
	tr := &countingTransport{}

	sc := scanner.NewOSVScanner(srv.URL, time.Minute, scanner.WithOSVHTTPClient(&http.Client{Transport: tr}))
	_, err := sc.Scan(context.Background(), &gate.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"})
	require.NoError(t, err)
	assert.Equal(t, int32(1), tr.n.Load())
}
