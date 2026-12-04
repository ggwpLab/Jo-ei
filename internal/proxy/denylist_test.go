package proxy_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/config"
	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/policy"
	"github.com/ggwpLab/Jo-ei/internal/proxy"
	"github.com/ggwpLab/Jo-ei/internal/proxy/adapters"
)

func TestHandler_DenylistWithoutCVEScanner(t *testing.T) {
	for _, cached := range []bool{false, true} {
		t.Run(map[bool]string{false: "cold", true: "cached"}[cached], func(t *testing.T) {
			up := makeUpstream(t, "pkg", "1", 72)
			defer up.Close()
			p := policy.NewRuntime(config.SupplyChainConfig{Mode: "off"}, config.CVEConfig{}, config.PolicyProfile{}, nil)
			cache := newFakeCache()
			adapter := adapters.NewPyPIAdapter([]string{up.URL})
			request := httptest.NewRequest("GET", "/packages/pkg-1-py3-none-any.whl", nil)
			if cached {
				path := filepath.Join(t.TempDir(), "artifact")
				require.NoError(t, os.WriteFile(path, []byte("cached unchecked response"), 0600))
				ref, ok := adapter.NormalizeRequest(request)
				require.True(t, ok)
				cache.entries[ref.Key()] = &gate.ArtifactEntry{ArtifactPath: path, ScanClean: true}
			}
			h := proxy.NewHandler(proxy.HandlerConfig{Adapter: adapter, Cache: cache, Filter: p, Policy: p, Logger: zerolog.Nop()})
			params := p.Current()
			params.Denylist = []string{"pypi/pkg@1"}
			require.NoError(t, p.Apply(params))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request)
			require.Equal(t, 403, w.Code, w.Body.String())
			require.Contains(t, w.Body.String(), "denylisted")
		})
	}
}

func TestHandler_PyPIAllRejectedFallbackStillEnforcesDenylist(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><a href="/packages/pkg-1-py3-none-any.whl" data-upload-time="2020-01-01T00:00:00Z">pkg-1-py3-none-any.whl</a></html>`)
	}))
	defer up.Close()
	p := policy.NewRuntime(config.SupplyChainConfig{Mode: "off"}, config.CVEConfig{}, config.PolicyProfile{Denylist: []string{"pypi/pkg"}}, nil)
	h := proxy.NewHandler(proxy.HandlerConfig{Adapter: adapters.NewPyPIAdapter([]string{up.URL}), Cache: newFakeCache(), Filter: p, Policy: p, MetadataPolicy: p, MetadataCache: proxy.NewMetadataCache(1<<20, time.Minute), Logger: zerolog.Nop()})
	index := httptest.NewRecorder()
	h.ServeHTTP(index, httptest.NewRequest("GET", "http://proxy.test/simple/pkg/", nil))
	require.Equal(t, 200, index.Code)
	require.Contains(t, index.Body.String(), "pkg-1-py3-none-any.whl")
	artifact := httptest.NewRecorder()
	h.ServeHTTP(artifact, httptest.NewRequest("GET", "/packages/pkg-1-py3-none-any.whl", nil))
	require.Equal(t, 403, artifact.Code)
	require.Contains(t, artifact.Body.String(), "denylisted")
}
