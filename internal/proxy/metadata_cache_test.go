package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/config"
	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/policy"
	"github.com/ggwpLab/Jo-ei/internal/proxy/adapters"
)

const cacheTestDocument = `{"name":"pkg","versions":{"1":{"dist":{"tarball":"https://registry.npmjs.org/pkg/-/pkg-1.tgz"}}},"time":{"1":"2020-01-01T00:00:00Z"}}`

type countedNPM struct {
	*adapters.NPMAdapter
	calls atomic.Int32
}

func (a *countedNPM) FilterVersions(doc []byte, ref *gate.MetadataRef, decide gate.VersionDecider, base string) (gate.FilteredDocument, error) {
	a.calls.Add(1)
	return a.NPMAdapter.FilterVersions(doc, ref, decide, base)
}

type metadataRecorderFunc func(gate.Event)

func (f metadataRecorderFunc) Record(ev gate.Event) { f(ev) }

func cachedMetadataFixture(t *testing.T, upstream http.HandlerFunc) (*Handler, *policy.Runtime, *countedNPM) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	a := &countedNPM{NPMAdapter: adapters.NewNPMAdapter([]string{up.URL})}
	p := policy.NewRuntime(config.SupplyChainConfig{Mode: "enforce", MinAgeHours: 24}, config.CVEConfig{BlockOn: "HIGH"}, config.PolicyProfile{}, nil)
	h := NewHandler(HandlerConfig{Adapter: a, Filter: p, Policy: p, MetadataPolicy: p, MetadataCache: NewMetadataCache(1<<20, time.Minute), Logger: zerolog.Nop()})
	t.Cleanup(func() { _ = h.cfg.Work.Shutdown(context.Background()) })
	return h, p, a
}

func cachedMetadataRequest(h *Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestMetadataCache_IdentityGzipAndNoRepeatedFiltering(t *testing.T) {
	var fetches atomic.Int32
	h, _, a := cachedMetadataFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_, _ = io.WriteString(w, cacheTestDocument)
	})
	identity := cachedMetadataRequest(h, httptest.NewRequest("GET", "http://proxy.test/pkg", nil))
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest("GET", "http://proxy.test/pkg", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		compressed := cachedMetadataRequest(h, r)
		require.Equal(t, "gzip", compressed.Header().Get("Content-Encoding"))
		reader, err := gzip.NewReader(bytes.NewReader(compressed.Body.Bytes()))
		require.NoError(t, err)
		body, err := io.ReadAll(reader)
		require.NoError(t, err)
		require.NoError(t, reader.Close())
		require.Equal(t, identity.Body.Bytes(), body)
	}
	require.Equal(t, int32(1), fetches.Load())
	require.Equal(t, int32(1), a.calls.Load())
}

func TestMetadataCache_UpstreamRestrictions(t *testing.T) {
	for _, header := range []http.Header{
		{"Cache-Control": {"no-store"}}, {"Cache-Control": {"private"}}, {"Cache-Control": {"no-cache"}},
		{"Cache-Control": {"max-age=0"}}, {"Cache-Control": {"max-age=30"}, "Age": {"40"}},
		{"Vary": {"*"}}, {"Vary": {"Origin"}}, {"Set-Cookie": {"session=private"}},
		{"Expires": {"Thu, 01 Jan 1970 00:00:00 GMT"}},
	} {
		t.Run(fmt.Sprint(header), func(t *testing.T) {
			var fetches atomic.Int32
			h, _, _ := cachedMetadataFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				fetches.Add(1)
				copyProxyHeaders(w.Header(), header)
				_, _ = io.WriteString(w, cacheTestDocument)
			})
			for i := 0; i < 2; i++ {
				require.Equal(t, 200, cachedMetadataRequest(h, httptest.NewRequest("GET", "/pkg", nil)).Code)
			}
			require.Equal(t, int32(2), fetches.Load())
		})
	}
}

func TestMetadataCache_RequestIsolation(t *testing.T) {
	var fetches atomic.Int32
	h, _, _ := cachedMetadataFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_, _ = io.WriteString(w, cacheTestDocument)
	})
	for _, tc := range []struct{ url, accept, auth, cookie string }{
		{"http://a.test/pkg", "", "", ""}, {"http://b.test/pkg", "", "", ""},
		{"http://a.test/pkg?q=1", "", "", ""}, {"http://a.test/pkg", "application/json", "", ""},
		{"http://a.test/pkg", "", "Bearer first", ""}, {"http://a.test/pkg", "", "Bearer second", ""},
		{"http://a.test/pkg", "", "", "session=first"}, {"http://a.test/pkg", "", "", "session=second"},
	} {
		for repeat := 0; repeat < 2; repeat++ {
			r := httptest.NewRequest("GET", tc.url, nil)
			r.Header.Set("Accept", tc.accept)
			r.Header.Set("Authorization", tc.auth)
			r.Header.Set("Cookie", tc.cookie)
			w := cachedMetadataRequest(h, r)
			require.Equal(t, 200, w.Code)
		}
	}
	require.Equal(t, int32(8), fetches.Load())
}

func TestMetadataCache_PolicyChangeDuringBuildDiscardsHolds(t *testing.T) {
	for _, mode := range []string{"cached", "refresh", "zero_size", "zero_ttl"} {
		t.Run(mode, func(t *testing.T) { metadataPolicyChangeDuringBuild(t, mode) })
	}
}

func metadataPolicyChangeDuringBuild(t *testing.T, mode string) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	doc := fmt.Sprintf(`{"name":"pkg","versions":{"1":{"dist":{"tarball":"https://registry.npmjs.org/pkg/-/pkg-1.tgz"}},"2":{"dist":{"tarball":"https://registry.npmjs.org/pkg/-/pkg-2.tgz"}}},"time":{"1":"2020-01-01T00:00:00Z","2":%q}}`, time.Now().UTC().Format(time.RFC3339))
	h, p, a := cachedMetadataFixture(t, func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
			}
		})
		_, _ = io.WriteString(w, doc)
	})
	var events atomic.Int32
	if mode == "zero_size" {
		h.cfg.MetadataCache.maxBytes = 0
	}
	if mode == "zero_ttl" {
		h.cfg.MetadataCache.ttl = 0
	}
	h.cfg.Recorder = metadataRecorderFunc(func(gate.Event) { events.Add(1) })
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		r := httptest.NewRequest("GET", "/pkg", nil)
		if mode == "refresh" {
			r.Header.Set("Cache-Control", "no-cache")
		}
		done <- cachedMetadataRequest(h, r)
	}()
	<-entered
	params := p.Current()
	params.Mode = "off"
	require.NoError(t, p.Apply(params))
	close(release)
	select {
	case response := <-done:
		require.Equal(t, 200, response.Code)
		require.Contains(t, response.Body.String(), "pkg-2.tgz")
	case <-time.After(5 * time.Second):
		t.Fatal("build did not finish")
	}
	require.Equal(t, int32(0), events.Load())
	require.Equal(t, int32(2), a.calls.Load())
}

func TestMetadataCache_CoalescesConcurrentResponses(t *testing.T) {
	var fetches atomic.Int32
	h, _, a := cachedMetadataFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_, _ = io.WriteString(w, cacheTestDocument)
	})
	var wg sync.WaitGroup
	responses := make(chan *httptest.ResponseRecorder, 20)
	for i := 0; i < 20; i++ {
		wg.Go(func() { responses <- cachedMetadataRequest(h, httptest.NewRequest("GET", "/pkg", nil)) })
	}
	wg.Wait()
	close(responses)
	for response := range responses {
		require.Equal(t, 200, response.Code)
	}
	require.Equal(t, int32(1), fetches.Load())
	require.Equal(t, int32(1), a.calls.Load())
}

func TestMetadataCache_BudgetEvictionAndExpiry(t *testing.T) {
	c := NewMetadataCache(1200, time.Minute)
	entry := func() *metadataResponse {
		return &metadataResponse{body: make([]byte, 700), expires: time.Now().Add(time.Hour)}
	}
	c.put("a", entry())
	require.NotNil(t, c.get("a"))
	c.put("b", entry())
	require.Nil(t, c.get("a"))
	require.NotNil(t, c.get("b"))
	require.LessOrEqual(t, c.bytes, int64(1200))
	large := entry()
	large.gzip = make([]byte, 700)
	c.put("large", large)
	require.Nil(t, c.get("large"))
	stale := entry()
	stale.expires = time.Now().Add(-time.Second)
	c.put("stale", stale)
	require.Nil(t, c.get("stale"))
}

func TestMetadataCache_ShutdownCancelsSharedFetch(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	h, _, _ := cachedMetadataFixture(t, func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-r.Context().Done():
		case <-release:
		}
		_, _ = io.WriteString(w, cacheTestDocument)
	})
	defer close(release)
	finished := make(chan struct{})
	go func() { cachedMetadataRequest(h, httptest.NewRequest("GET", "/pkg", nil)); close(finished) }()
	<-entered
	deadline, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- h.cfg.Work.Shutdown(deadline) }()
	select {
	case err := <-stopped:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(time.Second):
		t.Fatal("shared metadata fetch ignored service cancellation")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("metadata handler did not finish")
	}
}

func TestMetadataCache_ExpiryRebuildsReadyResponse(t *testing.T) {
	var fetches atomic.Int32
	h, _, _ := cachedMetadataFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_, _ = io.WriteString(w, cacheTestDocument)
	})
	h.cfg.MetadataCache.ttl = 10 * time.Millisecond
	require.Equal(t, 200, cachedMetadataRequest(h, httptest.NewRequest("GET", "/pkg", nil)).Code)
	<-time.After(15 * time.Millisecond)
	require.Equal(t, 200, cachedMetadataRequest(h, httptest.NewRequest("GET", "/pkg", nil)).Code)
	require.Equal(t, int32(2), fetches.Load())
}

func TestMetadataCache_ZeroDisablesRetention(t *testing.T) {
	for _, zeroTTL := range []bool{false, true} {
		t.Run(fmt.Sprint(zeroTTL), func(t *testing.T) {
			var fetches atomic.Int32
			h, _, adapter := cachedMetadataFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				fetches.Add(1)
				_, _ = io.WriteString(w, cacheTestDocument)
			})
			if zeroTTL {
				h.cfg.MetadataCache.ttl = 0
			} else {
				h.cfg.MetadataCache.maxBytes = 0
			}
			for i := 0; i < 2; i++ {
				require.Equal(t, 200, cachedMetadataRequest(h, httptest.NewRequest("GET", "/pkg", nil)).Code)
			}
			require.Equal(t, int32(2), fetches.Load())
			require.Equal(t, int32(2), adapter.calls.Load())
			require.Empty(t, h.cfg.MetadataCache.items)
		})
	}
}

func TestMetadataCache_AgeTransitionExpiresBeforeTTL(t *testing.T) {
	until := time.Now().UTC().Add(time.Second)
	doc := fmt.Sprintf(`{"name":"pkg","versions":{"1":{"dist":{"tarball":"https://registry.npmjs.org/pkg/-/pkg-1.tgz"}},"2":{"dist":{"tarball":"https://registry.npmjs.org/pkg/-/pkg-2.tgz"}}},"time":{"1":"2020-01-01T00:00:00Z","2":%q}}`, until.Add(-time.Hour).Format(time.RFC3339Nano))
	h, p, a := cachedMetadataFixture(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, doc) })
	params := p.Current()
	params.MinAgeHours = 1
	require.NoError(t, p.Apply(params))
	first := cachedMetadataRequest(h, httptest.NewRequest("GET", "/pkg", nil))
	require.NotContains(t, first.Body.String(), "pkg-2.tgz")
	<-time.After(time.Until(until) + time.Millisecond)
	second := cachedMetadataRequest(h, httptest.NewRequest("GET", "/pkg", nil))
	require.Contains(t, second.Body.String(), "pkg-2.tgz")
	require.Equal(t, int32(2), a.calls.Load())
}

func TestMetadataCache_CookiesRemainPerCaller(t *testing.T) {
	var fetches atomic.Int32
	h, _, _ := cachedMetadataFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		id := fetches.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "session", Value: fmt.Sprint(id)})
		_, _ = io.WriteString(w, cacheTestDocument)
	})
	var wg sync.WaitGroup
	responses := make(chan *httptest.ResponseRecorder, 12)
	for i := 0; i < 12; i++ {
		wg.Go(func() { responses <- cachedMetadataRequest(h, httptest.NewRequest("GET", "/pkg", nil)) })
	}
	wg.Wait()
	close(responses)
	seen := map[string]bool{}
	for response := range responses {
		cookies := response.Result().Cookies()
		require.Len(t, cookies, 1)
		require.False(t, seen[cookies[0].Value])
		seen[cookies[0].Value] = true
	}
	require.Len(t, seen, 12)
}

func TestMetadataCache_WarmResponseAndPolicyUpdate(t *testing.T) {
	var fetches atomic.Int32
	fresh := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	doc := fmt.Sprintf(`{"name":"pkg","versions":{"1":{"dist":{"tarball":"https://registry.npmjs.org/pkg/-/pkg-1.tgz"}},"2":{"dist":{"tarball":"https://registry.npmjs.org/pkg/-/pkg-2.tgz"}}},"time":{"1":"2020-01-01T00:00:00Z","2":%q}}`, fresh)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		w.Header().Set("Cache-Control", "max-age=300")
		_, _ = fmt.Fprint(w, doc)
	}))
	defer up.Close()
	runtime := policy.NewRuntime(config.SupplyChainConfig{Mode: "enforce", MinAgeHours: 24}, config.CVEConfig{BlockOn: "HIGH"}, config.PolicyProfile{}, nil)
	h := NewHandler(HandlerConfig{Adapter: adapters.NewNPMAdapter([]string{up.URL}), Filter: runtime, Policy: runtime, MetadataPolicy: runtime, MetadataCache: NewMetadataCache(1<<20, time.Minute), Logger: zerolog.Nop()})
	request := func(tag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://proxy.test/pkg", nil)
		r.Header.Set("If-None-Match", tag)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	first := request("")
	require.Equal(t, 200, first.Code)
	require.NotContains(t, first.Body.String(), "pkg-2.tgz")
	second := request(first.Header().Get("ETag"))
	require.Equal(t, 304, second.Code)
	require.Equal(t, "private, no-cache", second.Header().Get("Cache-Control"))
	require.Equal(t, int32(1), fetches.Load())
	p := runtime.Current()
	p.Mode = "off"
	require.NoError(t, runtime.Apply(p))
	third := request(first.Header().Get("ETag"))
	require.Equal(t, 200, third.Code)
	require.Contains(t, third.Body.String(), "pkg-2.tgz")
	require.Equal(t, int32(2), fetches.Load())
}

func TestMetadataCache_ForcedRefreshDoesNotSharePrivateResponses(t *testing.T) {
	var fetches atomic.Int32
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	h, _, _ := cachedMetadataFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		n := fetches.Add(1)
		entered <- struct{}{}
		<-release
		w.Header().Set("Set-Cookie", fmt.Sprintf("session=%d", n))
		_, _ = io.WriteString(w, cacheTestDocument)
	})
	responses := make(chan *httptest.ResponseRecorder, 2)
	for i := 0; i < 2; i++ {
		go func() {
			r := httptest.NewRequest("GET", "/pkg", nil)
			r.Header.Set("Cache-Control", "no-cache")
			responses <- cachedMetadataRequest(h, r)
		}()
	}
	<-entered
	// Allow the second caller to join a flight if refresh accidentally coalesces.
	select {
	case <-entered:
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	first, second := <-responses, <-responses
	require.Equal(t, 200, first.Code)
	require.Equal(t, 200, second.Code)
	require.NotEqual(t, first.Header().Get("Set-Cookie"), second.Header().Get("Set-Cookie"))
	require.Equal(t, int32(2), fetches.Load())
}

func TestMetadataCache_PublicationSerializesPolicyUpdate(t *testing.T) {
	doc := fmt.Sprintf(`{"name":"pkg","versions":{"1":{},"2":{},"3":{}},"time":{"1":"2020-01-01T00:00:00Z","2":%q,"3":%q}}`, time.Now().UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339))
	h, p, _ := cachedMetadataFixture(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, doc) })
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h.cfg.Recorder = metadataRecorderFunc(func(gate.Event) { once.Do(func() { close(entered); <-release }) })
	finished := make(chan struct{})
	go func() { cachedMetadataRequest(h, httptest.NewRequest("GET", "/pkg", nil)); close(finished) }()
	<-entered
	updated := make(chan error, 1)
	go func() { params := p.Current(); params.Mode = "off"; updated <- p.Apply(params) }()
	var early bool
	select {
	case err := <-updated:
		require.NoError(t, err)
		early = true
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	<-finished
	if !early {
		require.NoError(t, <-updated)
	}
	require.False(t, early, "policy update completed in the middle of publishing an old batch")
}

func TestMetadataCache_BoundsNonDocumentBody(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusMultipleChoices)
		_, _ = io.WriteString(w, strings.Repeat("x", 2<<20))
	}))
	defer up.Close()
	p := policy.NewRuntime(config.SupplyChainConfig{Mode: "off"}, config.CVEConfig{}, config.PolicyProfile{}, nil)
	h := NewHandler(HandlerConfig{Adapter: adapters.NewPyPIAdapter([]string{up.URL}), Filter: p, Policy: p, MetadataPolicy: p, MetadataCache: NewMetadataCache(1<<20, time.Minute), IndexMaxMB: 1, Logger: zerolog.Nop()})
	response := cachedMetadataRequest(h, httptest.NewRequest("GET", "/simple/pkg/", nil))
	require.Equal(t, 502, response.Code)
	require.Less(t, response.Body.Len(), 1024)
}
