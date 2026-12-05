//go:build integration

package integration_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/cache"
	"github.com/ggwpLab/Jo-ei/internal/config"
	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/proxy"
	"github.com/ggwpLab/Jo-ei/internal/proxy/adapters"
	"github.com/ggwpLab/Jo-ei/internal/supplychain"
)

type disconnectedScanner struct {
	started chan struct{}
	release <-chan struct{}
}

func (s disconnectedScanner) Scan(ctx context.Context, _ string) (*gate.AVResult, error) {
	close(s.started)
	select {
	case <-s.release:
		return &gate.AVResult{Clean: true}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestClientDisconnect_PersistsCheckedArtifact(t *testing.T) {
	up := newTestRegistry(t, "pkg", "1.0.0", 48)
	defer up.Close()
	lc, err := cache.NewLocalCache(cache.LocalCacheConfig{RootPath: t.TempDir()})
	require.NoError(t, err)
	defer lc.Close()
	started, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{}, 2)
	work := proxy.NewWorkGroup()
	defer work.Shutdown(context.Background())
	h := proxy.NewHandler(proxy.HandlerConfig{Adapter: adapters.NewPyPIAdapter([]string{up.URL}), Filter: supplychain.NewFilter(config.SupplyChainConfig{Mode: "enforce", MinAgeHours: 24}, nil), Cache: cache.AsArtifactCache(lc), Logger: zerolog.Nop(), AVScanner: disconnectedScanner{started, release}, Work: work})
	incoming := make(chan context.Context, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		incoming <- r.Context()
		h.ServeHTTP(w, r)
		completed <- struct{}{}
	}))
	defer srv.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	require.NoError(t, err)
	defer conn.Close()
	_, err = io.WriteString(conn, "GET /packages/pkg-1.0.0-py3-none-any.whl HTTP/1.1\r\nHost: proxy\r\n\r\n")
	require.NoError(t, err)
	client := <-incoming
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("scanner did not start")
	}
	require.NoError(t, conn.Close())
	<-client.Done()
	close(release)
	select {
	case <-completed:
	case <-time.After(5 * time.Second):
		t.Fatal("work did not finish")
	}
	ref := &gate.PackageRef{Ecosystem: "pypi", Name: "pkg", Version: "1.0.0", Classifier: "pkg-1.0.0-py3-none-any.whl"}
	entry, ok := lc.Get(ref)
	require.True(t, ok)
	require.True(t, entry.ScanClean)
	body, err := os.ReadFile(entry.ArtifactPath)
	require.NoError(t, err)
	require.Equal(t, "fake-wheel-content-for-pkg-1.0.0", string(body))
	resp, err := http.Get(srv.URL + "/packages/pkg-1.0.0-py3-none-any.whl")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, "HIT", resp.Header.Get("X-Joei-Cache"))
}
