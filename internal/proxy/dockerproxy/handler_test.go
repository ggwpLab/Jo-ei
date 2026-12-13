package dockerproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/httpx"
	"github.com/ggwpLab/Jo-ei/internal/logx"
)

func TestNewAssemblesHandler(t *testing.T) {
	srvURL, repo, ref := newGateTestServer(t)
	h := New(HandlerDeps{
		Upstreams:     []string{srvURL},
		Scanner:       stubScanner{},
		AV:            stubAV{},
		Filter:        allowFilter{},
		Policy:        findingPolicy{},
		Cache:         newFakeCache(),
		MaxLayerBytes: 0,
		Recorder:      &recspy{},
		Logger:        zerolog.Nop(),
	})
	req := httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+ref, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("assembled handler status = %d", w.Code)
	}
}

type recspy struct{ events []gate.Event }

func (r *recspy) Record(e gate.Event) { r.events = append(r.events, e) }

func newTestHandler(t *testing.T, sc ImageScanner, av gate.AVScanner, rec gate.Recorder) (*Handler, string, string) {
	return newTestHandlerWithLogger(t, sc, av, rec, zerolog.Nop())
}

func newTestHandlerWithLogger(t *testing.T, sc ImageScanner, av gate.AVScanner, rec gate.Recorder, logger zerolog.Logger) (*Handler, string, string) {
	srvURL, repo, ref := newGateTestServer(t)
	adapter := NewAdapter([]string{srvURL}, nil)
	store := newVerdictStore(newFakeCache())
	mgate := newManifestGate(gateDeps{
		adapter: adapter, scanner: sc, av: av,
		filter: allowFilter{}, policy: findingPolicy{},
		store: store, logger: zerolog.Nop(),
	})
	h := NewHandler(Config{Adapter: adapter, Gate: mgate, Store: store, Recorder: rec, Logger: logger})
	return h, repo, ref
}

func TestHandlerColdPullWithoutAV(t *testing.T) {
	h, repo, tag := newTestHandler(t, stubScanner{}, nil, &recspy{})
	for _, path := range []string{"manifests/" + tag, "blobs/sha256:cfg", "blobs/sha256:layer1"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/"+path, nil))
		if w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	h.cfg.Gate.av = stubAV{infected: true}
	for _, path := range []string{"blobs/sha256:layer1", "manifests/" + tag} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/"+path, nil))
		if w.Code == http.StatusOK {
			t.Fatalf("served %s without AV after enabling it", path)
		}
	}
}

func TestHandlerZeroWaitFinishesAfterDisconnect(t *testing.T) {
	h, repo, tag := newTestHandler(t, stubScanner{}, stubAV{}, &recspy{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/"+repo+"/manifests/"+tag, nil))
	if _, _, found := h.cfg.Store.GetImageVerdict(repo, "sha256:img"); !found {
		t.Fatalf("manifest missing after disconnect: %d %s", w.Code, w.Body)
	}
}

func TestHandlerPing(t *testing.T) {
	h, _, _ := newTestHandler(t, stubScanner{}, stubAV{}, &recspy{})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("ping status = %d", w.Code)
	}
	if w.Header().Get("Docker-Distribution-API-Version") != "registry/2.0" {
		t.Error("missing API version header")
	}
}

func TestHandlerManifestCleanServes(t *testing.T) {
	rec := &recspy{}
	h, repo, ref := newTestHandler(t, stubScanner{}, stubAV{}, rec)
	req := httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+ref, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("manifest status = %d, body=%s", w.Code, w.Body.String())
	}
	if len(rec.events) != 1 || rec.events[0].Verdict != gate.VerdictPass {
		t.Errorf("events = %+v", rec.events)
	}
}

func TestHandlerManifestContentLength(t *testing.T) {
	for _, mediaType := range []string{mediaTypeOCIIndex, mediaTypeSchema2List, mediaTypeOCIManifest, mediaTypeSchema2Manifest} {
		for _, firstMethod := range []string{http.MethodHead, http.MethodGet} {
			t.Run(mediaType+"/"+firstMethod, func(t *testing.T) {
				body := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"digest":"sha256:cfg"},"layers":[]}`, mediaType)
				if isIndexMediaType(mediaType) {
					body = fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[]}`, mediaType)
				}
				// Exceed net/http's automatic Content-Length buffering threshold.
				body += strings.Repeat(" ", 4096)
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/v2/library/test/manifests/latest", "/v2/library/test/manifests/sha256:img":
						w.Header().Set("Content-Type", mediaType)
						w.Header().Set("Docker-Content-Digest", "sha256:img")
						_, _ = w.Write([]byte(body))
					case "/v2/library/test/blobs/sha256:cfg":
						_, _ = w.Write([]byte(`{"created":"2020-01-01T00:00:00Z"}`))
					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(upstream.Close)
				rec := &recspy{}
				h := New(HandlerDeps{
					Upstreams: []string{upstream.URL}, Scanner: stubScanner{}, AV: stubAV{},
					Filter: allowFilter{}, Policy: findingPolicy{}, Cache: newFakeCache(),
					Recorder: rec, Logger: zerolog.Nop(),
				})
				for _, ref := range []string{"latest", "latest", "sha256:img"} {
					methods := []string{http.MethodHead, http.MethodGet}
					if firstMethod == http.MethodGet {
						methods = []string{http.MethodGet, http.MethodHead}
					}
					for _, method := range methods {
						w := httptest.NewRecorder()
						h.ServeHTTP(w, httptest.NewRequest(method, "/library/test/manifests/"+ref, nil))
						if w.Code != http.StatusOK {
							t.Fatalf("%s %s: status=%d body=%s", method, ref, w.Code, w.Body.String())
						}
						if got := w.Header().Get("Content-Length"); got != strconv.Itoa(len(body)) {
							t.Errorf("%s %s: Content-Length=%q, want %d", method, ref, got, len(body))
						}
						if w.Header().Get("Docker-Content-Digest") != "sha256:img" || w.Header().Get("Content-Type") != mediaType {
							t.Errorf("%s %s: headers=%v", method, ref, w.Header())
						}
						wantBody := body
						if method == http.MethodHead {
							wantBody = ""
						}
						if w.Body.String() != wantBody {
							t.Errorf("%s %s: body differs (got %d bytes, want %d)", method, ref, w.Body.Len(), len(wantBody))
						}
					}
				}
				if isIndexMediaType(mediaType) {
					if len(rec.events) != 0 {
						t.Errorf("index recorded events: %+v", rec.events)
					}
				} else {
					for i, ev := range rec.events {
						want := gate.VerdictCache
						if i == 0 {
							want = gate.VerdictPass
						}
						if ev.Verdict != want {
							t.Errorf("event %d verdict=%s, want %s", i, ev.Verdict, want)
						}
					}
					if len(rec.events) != 6 {
						t.Errorf("events=%d, want 6", len(rec.events))
					}
				}
			})
		}
	}
}

func TestHandlerManifestCacheReadFailure(t *testing.T) {
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		for _, missing := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/missing=%t", method, missing), func(t *testing.T) {
				rec := &recspy{}
				h, repo, ref := newTestHandler(t, stubScanner{}, stubAV{}, rec)
				// Seed dependencies so the gate reaches the cached manifest read.
				if _, _, err := h.cfg.Gate.Evaluate(t.Context(), repo, ref); err != nil {
					t.Fatal(err)
				}
				path := t.TempDir()
				if missing {
					path = filepath.Join(path, "missing-manifest")
				}
				if err := h.cfg.Store.PutImageVerdict(repo, "sha256:img", path, true, "ok"); err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(method, "/"+repo+"/manifests/"+ref, nil))
				if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "UNAVAILABLE") {
					t.Errorf("status=%d body=%s, want cache-read error", w.Code, w.Body.String())
				}
				if w.Header().Get("Content-Length") != "" {
					t.Errorf("error declares manifest size: %v", w.Header())
				}
				if len(rec.events) != 1 || rec.events[0].Reason != "cache_read_error" || rec.events[0].Verdict != gate.VerdictError {
					t.Errorf("events=%+v", rec.events)
				}
			})
		}
	}
}

func TestHandlerManifestHeadFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		scanner stubScanner
		av      stubAV
		unknown bool
		status  int
		code    string
	}{
		{name: "cve", scanner: stubScanner{findings: []gate.CVEFinding{{ID: "CVE-1", Severity: gate.SeverityHigh}}}, status: http.StatusForbidden, code: "DENIED"},
		{name: "malware", av: stubAV{infected: true}, status: http.StatusForbidden, code: "DENIED"},
		{name: "scanner error", scanner: stubScanner{err: errors.New("scan unavailable")}, status: http.StatusBadGateway, code: "UNAVAILABLE"},
		{name: "unknown manifest", unknown: true, status: http.StatusNotFound, code: "MANIFEST_UNKNOWN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, repo, ref := newTestHandler(t, tc.scanner, tc.av, &recspy{})
			if tc.unknown {
				ref = "missing"
			}
			for range 2 {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(http.MethodHead, "/"+repo+"/manifests/"+ref, nil))
				if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) {
					t.Errorf("status=%d body=%s, want %d %s", w.Code, w.Body.String(), tc.status, tc.code)
				}
				if w.Header().Get("Content-Length") != "" {
					t.Errorf("failure declares manifest length: %v", w.Header())
				}
			}
		})
	}
}

func TestHandlerManifestCacheHitRecordsCacheVerdict(t *testing.T) {
	rec := &recspy{}
	h, repo, ref := newTestHandler(t, stubScanner{}, stubAV{}, rec)

	pull := func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+ref, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("manifest status = %d, body=%s", w.Code, w.Body.String())
		}
	}
	// First pull evaluates the gate; second is served from the cached verdict.
	pull()
	pull()

	if len(rec.events) != 2 {
		t.Fatalf("want 2 events, got %d: %+v", len(rec.events), rec.events)
	}
	if rec.events[0].Verdict != gate.VerdictPass {
		t.Errorf("first pull verdict = %q, want PASS", rec.events[0].Verdict)
	}
	if rec.events[1].Verdict != gate.VerdictCache || rec.events[1].Gate != gate.GateCache {
		t.Errorf("second pull verdict/gate = %q/%q, want CACHE/cache",
			rec.events[1].Verdict, rec.events[1].Gate)
	}
}

func TestHandlerManifestCVEBlocked403(t *testing.T) {
	rec := &recspy{}
	h, repo, ref := newTestHandler(t,
		stubScanner{findings: []gate.CVEFinding{{ID: "CVE-1", Severity: gate.SeverityHigh}}},
		stubAV{}, rec)
	req := httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+ref, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "DENIED") {
		t.Errorf("body = %s", w.Body.String())
	}
	if len(rec.events) != 1 || rec.events[0].Verdict != gate.VerdictBlock {
		t.Errorf("events = %+v", rec.events)
	}
}

// newMultiArchServer serves a multi-arch index at repo:tag whose amd64 child is
// a concrete schema2 image (config + 1 layer). Returns url, repo, tag, and the
// amd64 child digest the client fetches after platform selection.
func newMultiArchServer(t *testing.T) (url, repo, tag, childDigest string) {
	t.Helper()
	repo, tag, childDigest = "library/test", "3.21", "sha256:amd"
	const (
		cfgDigest = "sha256:cfg"
		layDigest = "sha256:layer1"
	)
	layBody := "layerdata"
	index := map[string]interface{}{
		"schemaVersion": 2,
		"mediaType":     mediaTypeOCIIndex,
		"manifests": []map[string]interface{}{
			{"digest": "sha256:arm", "mediaType": mediaTypeOCIManifest,
				"platform": map[string]string{"os": "linux", "architecture": "arm64"}},
			{"digest": childDigest, "mediaType": mediaTypeOCIManifest,
				"platform": map[string]string{"os": "linux", "architecture": "amd64"}},
		},
	}
	child := map[string]interface{}{
		"schemaVersion": 2,
		"mediaType":     mediaTypeSchema2Manifest,
		"config":        map[string]string{"digest": cfgDigest},
		"layers": []map[string]interface{}{
			{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "digest": layDigest, "size": len(layBody)},
		},
	}
	indexBytes, _ := json.Marshal(index)
	childBytes, _ := json.Marshal(child)

	mux := http.NewServeMux()
	mux.HandleFunc(fmt.Sprintf("/v2/%s/manifests/%s", repo, tag), func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", mediaTypeOCIIndex)
		w.Header().Set("Docker-Content-Digest", "sha256:index")
		_, _ = w.Write(indexBytes)
	})
	mux.HandleFunc(fmt.Sprintf("/v2/%s/manifests/%s", repo, childDigest), func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", mediaTypeSchema2Manifest)
		w.Header().Set("Docker-Content-Digest", childDigest)
		_, _ = w.Write(childBytes)
	})
	mux.HandleFunc(fmt.Sprintf("/v2/%s/blobs/%s", repo, cfgDigest), func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"created":"2020-01-01T00:00:00Z"}`))
	})
	mux.HandleFunc(fmt.Sprintf("/v2/%s/blobs/%s", repo, layDigest), func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(layBody))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, repo, tag, childDigest
}

// A multi-arch pull asks for repo:tag (an index, served un-gated and not
// recorded) and then fetches the platform child manifest by digest (gated and
// recorded). The recorded feed entry must show the human tag, not the opaque
// child digest.
func TestHandlerMultiArchRecordsTagNotDigest(t *testing.T) {
	srvURL, repo, tag, childDigest := newMultiArchServer(t)
	rec := &recspy{}
	h := New(HandlerDeps{
		Upstreams: []string{srvURL},
		Scanner:   stubScanner{},
		AV:        stubAV{},
		Filter:    allowFilter{},
		Policy:    findingPolicy{},
		Cache:     newFakeCache(),
		Recorder:  rec,
		Logger:    zerolog.Nop(),
	})

	// 1. Pull the index by tag: passthrough, not recorded, learns digestв†’tag.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+tag, nil))
	// 2. Pull the platform child by digest: gated and recorded.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+childDigest, nil))

	if w.Code != http.StatusOK {
		t.Fatalf("child manifest status = %d, body=%s", w.Code, w.Body.String())
	}
	if len(rec.events) != 1 {
		t.Fatalf("want exactly 1 event (index passthrough not recorded), got %+v", rec.events)
	}
	if rec.events[0].Version != tag {
		t.Errorf("feed Version = %q, want the tag %q (not the platform digest %q)",
			rec.events[0].Version, tag, childDigest)
	}
}

func TestHandlerIndexPassthroughNoTelemetry(t *testing.T) {
	srvURL, repo, ref := newIndexGateServer(t)
	rec := &recspy{}
	h := New(HandlerDeps{
		Upstreams: []string{srvURL},
		// Both would block a concrete manifest; the index must not be gated.
		Scanner:  stubScanner{findings: []gate.CVEFinding{{ID: "CVE-1", Severity: gate.SeverityHigh}}},
		AV:       stubAV{infected: true},
		Filter:   allowFilter{},
		Policy:   findingPolicy{},
		Cache:    newFakeCache(),
		Recorder: rec,
		Logger:   zerolog.Nop(),
	})
	req := httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+ref, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("index status = %d, want 200", w.Code)
	}
	if len(rec.events) != 0 {
		t.Errorf("index passthrough must not record a feed event, got %+v", rec.events)
	}
}

func TestHandlerSupplyChainBlockRecordsBlockUntil(t *testing.T) {
	srvURL, repo, ref := newGateTestServer(t)
	adapter := NewAdapter([]string{srvURL}, nil)
	store := newVerdictStore(newFakeCache())
	mgate := newManifestGate(gateDeps{
		adapter: adapter, scanner: stubScanner{}, av: stubAV{},
		filter: blockFilter{published: time.Now().Add(-time.Hour), blockUntil: time.Now().Add(23 * time.Hour)},
		policy: findingPolicy{},
		store:  store, logger: zerolog.Nop(),
	})
	rec := &recspy{}
	h := NewHandler(Config{Adapter: adapter, Gate: mgate, Store: store, Recorder: rec, Logger: zerolog.Nop()})

	pull := func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+ref, nil))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
		}
	}
	// Two pulls: the second must not be shadowed by a cached zero-block verdict.
	pull()
	pull()

	if len(rec.events) != 2 {
		t.Fatalf("want 2 block events, got %d: %+v", len(rec.events), rec.events)
	}
	for i, ev := range rec.events {
		if ev.Verdict != gate.VerdictBlock || ev.Gate != gate.GateSupply {
			t.Errorf("event %d: verdict=%q gate=%q, want block/supply", i, ev.Verdict, ev.Gate)
		}
		if ev.BlockUntil.IsZero() {
			t.Errorf("event %d: BlockUntil is zero — image will not appear in quarantine", i)
		}
	}
}

// logLines decodes zerolog JSON output into one map per line.
func logLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("decoding log line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func TestHandlerManifestAllowLogsVerdict(t *testing.T) {
	var buf bytes.Buffer
	h, repo, ref := newTestHandlerWithLogger(t, stubScanner{}, stubAV{}, &recspy{}, zerolog.New(&buf))

	for i := range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+ref, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("pull %d status = %d, body=%s", i, w.Code, w.Body.String())
		}
	}

	var verdicts []string
	for _, l := range logLines(t, &buf) {
		if l["component"] != "docker" || l["request_id"] == nil {
			t.Errorf("line lacks component/request_id: %v", l)
		}
		if l["message"] == logx.MsgOutcome {
			if l["level"] != "info" {
				t.Errorf("outcome log level = %v, want info", l["level"])
			}
			if l["digest"] == nil || l["ecosystem"] != "docker" || l["package"] != repo || l["version"] != ref {
				t.Errorf("outcome log missing identity fields: %v", l)
			}
			verdicts = append(verdicts, fmt.Sprint(l["verdict"]))
		}
	}
	if strings.Join(verdicts, ",") != gate.VerdictPass+","+gate.VerdictCache {
		t.Fatalf("logged verdicts = %v, want [PASS CACHE]; log:\n%s", verdicts, buf.String())
	}
}

func TestHandlerReferrersFallbackLogsOnlyDebug(t *testing.T) {
	var logs bytes.Buffer
	h, repo, _ := newTestHandlerWithLogger(t, stubScanner{}, stubAV{}, &recspy{}, zerolog.New(&logs))
	digest := strings.Repeat("a", 64)
	get := func(path string) {
		t.Helper()
		logs.Reset()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/"+path, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s status %d", path, w.Code)
		}
	}
	get("referrers/sha256:" + digest)
	get("manifests/sha256-" + strings.Repeat("b", 64))
	if !strings.Contains(logs.String(), `"verdict":"ERROR"`) {
		t.Fatal("unrelated tag lost its diagnostic")
	}
	get("manifests/sha256-" + digest)
	if strings.Contains(logs.String(), `"verdict":"ERROR"`) || strings.Contains(logs.String(), `"level":"warn"`) {
		t.Errorf("optional metadata logged as a failure: %s", logs.String())
	}
	get("manifests/sha256-" + digest)
	if !strings.Contains(logs.String(), `"verdict":"ERROR"`) {
		t.Fatal("standalone tag lookup lost its diagnostic")
	}
}

func TestHandlerManifestUnknownReturns404(t *testing.T) {
	rec := &recspy{}
	h, repo, _ := newTestHandler(t, stubScanner{}, stubAV{}, rec)

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/sha256-deadbeef", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "MANIFEST_UNKNOWN") {
		t.Errorf("body = %s, want MANIFEST_UNKNOWN error code", w.Body.String())
	}
	if len(rec.events) != 0 {
		t.Errorf("events = %+v, want no recorded 404 outcome", rec.events)
	}
}

// A manifest absent from one mirror while another throttles is not
// MANIFEST_UNKNOWN and not an outage: TOOMANYREQUESTS with Retry-After.
func TestHandlerManifestNotFoundPlusThrottledReturns429(t *testing.T) {
	srvURL, repo, _ := newGateTestServer(t)
	throttled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "20")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(throttled.Close)

	cb := httpx.NewCircuitBreaker(http.DefaultTransport, time.Millisecond, time.Minute)
	adapter := NewAdapter([]string{srvURL, throttled.URL}, &http.Client{Transport: cb})
	store := newVerdictStore(newFakeCache())
	mgate := newManifestGate(gateDeps{
		adapter: adapter, scanner: stubScanner{}, av: stubAV{},
		filter: allowFilter{}, policy: findingPolicy{},
		store: store, logger: zerolog.Nop(),
	})
	rec := &recspy{}
	h := NewHandler(Config{Adapter: adapter, Gate: mgate, Store: store, Recorder: rec, Logger: zerolog.Nop(), Throttles: cb})

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/sha256-deadbeef", nil))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429; body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "TOOMANYREQUESTS") {
		t.Errorf("body = %s, want TOOMANYREQUESTS error code", w.Body.String())
	}
	if got := w.Header().Get("Retry-After"); got != "20" && got != "21" {
		t.Errorf("Retry-After = %q, want ~20", got)
	}
	if len(rec.events) != 0 {
		t.Errorf("events = %+v, want no recorded 429 outcome", rec.events)
	}
}

// A cached layer is served with its length, so the docker client can tell a
// truncated transfer from a complete one.
func TestHandlerBlobCarriesContentLength(t *testing.T) {
	srvURL, repo, _, childDigest := newMultiArchServer(t)
	h := New(HandlerDeps{
		Upstreams: []string{srvURL},
		Scanner:   stubScanner{},
		AV:        stubAV{},
		Filter:    allowFilter{},
		Policy:    findingPolicy{},
		Cache:     newFakeCache(),
		Recorder:  &recspy{},
		Logger:    zerolog.Nop(),
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+childDigest, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("manifest status = %d, body=%s", w.Code, w.Body.String())
	}

	var child struct {
		Layers []struct{ Digest string } `json:"layers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &child); err != nil || len(child.Layers) != 1 {
		t.Fatalf("decoding child manifest: %v (%s)", err, w.Body.String())
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/blobs/"+child.Layers[0].Digest, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("blob status = %d", w.Code)
	}
	if got, want := w.Header().Get("Content-Length"), strconv.Itoa(w.Body.Len()); got != want {
		t.Errorf("Content-Length = %q, want %q", got, want)
	}
}

// pathAV records the files it was asked to scan.
type pathAV struct{ paths []string }

func (p *pathAV) Scan(_ context.Context, path string) (*gate.AVResult, error) {
	p.paths = append(p.paths, path)
	return &gate.AVResult{Clean: true}, nil
}

func TestHandlerLayersBufferedInTempDir(t *testing.T) {
	srvURL, repo, _, childDigest := newMultiArchServer(t)
	dir := t.TempDir()
	av := &pathAV{}
	h := New(HandlerDeps{
		Upstreams: []string{srvURL},
		Scanner:   stubScanner{},
		AV:        av,
		Filter:    allowFilter{},
		Policy:    findingPolicy{},
		Cache:     newFakeCache(),
		Recorder:  &recspy{},
		Logger:    zerolog.Nop(),
		TempDir:   dir,
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+childDigest, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("manifest status = %d, body=%s", w.Code, w.Body.String())
	}
	if len(av.paths) == 0 {
		t.Fatal("no layer was scanned")
	}
	for _, p := range av.paths {
		if filepath.Dir(p) != dir {
			t.Errorf("scanned %q, want a file in %q", p, dir)
		}
	}
}

// slowScanner takes d to scan, standing in for a multi-minute first scan.
type slowScanner struct {
	stubScanner
	d time.Duration
}

func (s slowScanner) ScanImage(ctx context.Context, ref string) (*ImageScanResult, error) {
	time.Sleep(s.d)
	return s.stubScanner.ScanImage(ctx, ref)
}

// syncRec is a recorder safe for events recorded from a background scan.
type syncRec struct {
	mu     sync.Mutex
	events []gate.Event
}

func (r *syncRec) Record(e gate.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

// waitFor polls until an event matching ok is recorded.
func (r *syncRec) waitFor(t *testing.T, ok func(gate.Event) bool) gate.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		for _, e := range r.events {
			if ok(e) {
				r.mu.Unlock()
				return e
			}
		}
		r.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no matching event recorded; got %+v", r.events)
	return gate.Event{}
}

func slowHandler(t *testing.T, sc ImageScanner, rec gate.Recorder) (http.Handler, string, string) {
	t.Helper()
	srvURL, repo, ref := newGateTestServer(t)
	return New(HandlerDeps{
		Upstreams: []string{srvURL}, Scanner: sc, AV: stubAV{}, Filter: allowFilter{},
		Policy: findingPolicy{}, Cache: newFakeCache(), Recorder: rec, Logger: zerolog.Nop(),
		ClientWait: 50 * time.Millisecond,
	}), repo, ref
}

// containerd gives up after 30 s without response headers. A first scan that
// takes longer is answered with 503 + Retry-After instead, while the scan
// keeps running; the retry is served from its verdict.
func TestHandlerSlowGateAnswersRetryLater(t *testing.T) {
	h, repo, ref := slowHandler(t, slowScanner{d: 300 * time.Millisecond}, &syncRec{})
	path := "/" + repo + "/manifests/" + ref

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("first request status = %d, want 503", w.Code)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Error("503 must carry Retry-After")
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("retry status = %d, want 200 once the scan finished", w.Code)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// The client got a 503, but the scan's real outcome — here a block with its
// CVE list — must still reach the feed.
func TestHandlerSlowGateRecordsRealVerdict(t *testing.T) {
	rec := &syncRec{}
	finding := gate.CVEFinding{ID: "CVE-2026-1", Severity: gate.SeverityHigh}
	h, repo, ref := slowHandler(t, slowScanner{stubScanner: stubScanner{findings: []gate.CVEFinding{finding}}, d: 200 * time.Millisecond}, rec)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+ref, nil))

	ev := rec.waitFor(t, func(e gate.Event) bool { return e.Verdict == gate.VerdictBlock })
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.events) != 1 {
		t.Errorf("want only final verdict in history, got %+v", rec.events)
	}
	if len(ev.CVEs) != 1 || ev.CVEs[0].ID != "CVE-2026-1" {
		t.Errorf("block event CVEs = %+v, want the finding", ev.CVEs)
	}
}

// A background scan that fails must not vanish behind "scan in progress".
func TestHandlerSlowGateRecordsBackgroundError(t *testing.T) {
	rec := &syncRec{}
	h, repo, ref := slowHandler(t, slowScanner{stubScanner: stubScanner{err: errors.New("trivy timeout")}, d: 200 * time.Millisecond}, rec)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/"+repo+"/manifests/"+ref, nil))

	rec.waitFor(t, func(e gate.Event) bool { return e.Verdict == gate.VerdictError && e.Reason == "gate_error" })
}

func TestHandlerBlockedMultiArchPreservesRequestedDigest(t *testing.T) {
	srvURL, repo, tag, digest := newMultiArchServer(t)
	rec := &recspy{}
	h := New(HandlerDeps{Upstreams: []string{srvURL}, Scanner: stubScanner{findings: []gate.CVEFinding{{ID: "CVE-1", Severity: gate.SeverityHigh}}}, AV: stubAV{}, Filter: allowFilter{}, Policy: findingPolicy{}, Cache: newFakeCache(), Recorder: rec, Logger: zerolog.Nop()})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/"+repo+"/manifests/"+tag, nil))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/"+repo+"/manifests/"+digest, nil))
	if w.Code != 403 || len(rec.events) != 1 {
		t.Fatalf("status=%d events=%+v", w.Code, rec.events)
	}
	blob, _ := json.Marshal(rec.events[0])
	var fields map[string]any
	_ = json.Unmarshal(blob, &fields)
	if fields["RequestedVersion"] != digest || fields["Version"] != tag {
		t.Fatalf("lost requested reference: %s", blob)
	}
}
