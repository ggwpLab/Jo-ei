//go:build integration

package integration_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/cache"
	"github.com/ggwpLab/Jo-ei/internal/config"
	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/lookup"
	"github.com/ggwpLab/Jo-ei/internal/proxy"
	"github.com/ggwpLab/Jo-ei/internal/proxy/adapters"
	"github.com/ggwpLab/Jo-ei/internal/storage"
	"github.com/ggwpLab/Jo-ei/internal/supplychain"
	"github.com/ggwpLab/Jo-ei/internal/telemetry"
)

func TestPublicLookup_Unrecorded404PreservesLastObservation(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	db, err := storage.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer db.Close()
	store, err := telemetry.Open(db, 30, 365, zerolog.Nop())
	require.NoError(t, err)
	defer store.Close()
	lc, err := cache.NewLocalCache(cache.LocalCacheConfig{RootPath: t.TempDir()})
	require.NoError(t, err)
	defer lc.Close()
	adapter := adapters.NewMavenAdapter([]string{up.URL})
	h := proxy.NewHandler(proxy.HandlerConfig{Adapter: adapter, Filter: supplychain.NewFilter(config.SupplyChainConfig{Mode: "off"}, nil), Cache: cache.AsArtifactCache(lc), Recorder: store, Logger: zerolog.Nop()})
	request := httptest.NewRequest("GET", "/com/example/pkg/1.0/pkg-1.0.jar", nil)
	ref, ok := adapter.NormalizeRequest(request)
	require.True(t, ok)
	query := url.Values{"ecosystem": {ref.Ecosystem}, "name": {ref.Name}, "version": {ref.Version}}
	public := lookup.NewHandler(store, zerolog.Nop())
	for _, known := range []bool{false, true} {
		if known {
			store.Record(gate.Event{RequestID: "prior", Time: time.Now(), Ecosystem: ref.Ecosystem, Package: ref.Name, Version: ref.Version, Verdict: gate.VerdictPass, HTTPStatus: 200})
		}
		missing := httptest.NewRecorder()
		h.ServeHTTP(missing, request.Clone(context.Background()))
		require.Equal(t, 404, missing.Code)
		require.NoError(t, store.Flush(t.Context()))
		w := httptest.NewRecorder()
		public.ServeHTTP(w, httptest.NewRequest("GET", "/lookup/api/result?"+query.Encode(), nil))
		require.Equal(t, 200, w.Code)
		var result struct {
			Found  bool `json:"found"`
			Result struct {
				RequestID string `json:"request_id"`
			} `json:"result"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
		require.Equal(t, known, result.Found)
		if known {
			require.Equal(t, "prior", result.Result.RequestID)
		}
	}
}
