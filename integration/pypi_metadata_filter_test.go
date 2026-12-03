//go:build integration

package integration_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/config"
	"github.com/ggwpLab/Jo-ei/internal/proxy"
	"github.com/ggwpLab/Jo-ei/internal/proxy/adapters"
	"github.com/ggwpLab/Jo-ei/internal/storage"
	"github.com/ggwpLab/Jo-ei/internal/supplychain"
	"github.com/ggwpLab/Jo-ei/internal/telemetry"
)

func TestPyPI_MetadataAgeHoldAndArtifactGate(t *testing.T) {
	fresh := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		file := fmt.Sprintf(`{"filename":"pkg-1.0-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/pkg-1.0-py3-none-any.whl","upload_time_iso_8601":%q}`, fresh.Format(time.RFC3339))
		if r.URL.Path == "/pypi/pkg/1.0/json" {
			_, _ = fmt.Fprintf(w, `{"urls":[%s]}`, file)
			return
		}
		_, _ = fmt.Fprintf(w, `{"releases":{"1.0":[{"url":"/packages/pkg-1.0.tar.gz","upload_time_iso_8601":"2020-01-01T00:00:00Z"},%s]}}`, file)
	}))
	defer up.Close()
	db, err := storage.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer db.Close()
	store, err := telemetry.Open(db, 30, 365, zerolog.Nop())
	require.NoError(t, err)
	defer store.Close()
	h := proxy.NewHandler(proxy.HandlerConfig{Adapter: adapters.NewPyPIAdapter([]string{up.URL}), Filter: supplychain.NewFilter(config.SupplyChainConfig{Mode: "enforce", MinAgeHours: 24}, nil), Recorder: store, Logger: zerolog.Nop()})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/pypi/pkg/json", nil))
	require.Equal(t, 200, w.Code)
	require.NotContains(t, w.Body.String(), "pkg-1.0-py3-none-any.whl")
	require.NoError(t, store.Flush(context.Background()))
	holds := store.Quarantine(context.Background(), time.Now())
	require.Len(t, holds, 1)
	require.Equal(t, "metadata", holds[0].Source)
	require.Equal(t, fresh.Add(24*time.Hour), holds[0].BlockUntil)
}
