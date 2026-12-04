package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/config"
	"github.com/ggwpLab/Jo-ei/internal/proxy/adapters"
	"github.com/ggwpLab/Jo-ei/internal/supplychain"
)

func TestIndex_FiltersFreshPyPIFiles(t *testing.T) {
	fresh := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	api := fmt.Sprintf(`{"releases":{"1.0.0":[{"filename":"pkg-1.0.0.tar.gz","url":"https://files.pythonhosted.org/packages/pkg-1.0.0.tar.gz","upload_time_iso_8601":"2020-01-01T00:00:00Z"},{"filename":"pkg-1.0.0-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/pkg-1.0.0-py3-none-any.whl","upload_time_iso_8601":%q}]}}`, fresh)
	for _, tc := range []struct {
		name, ctype, path, doc string
		supplement             int32
	}{
		{"html", "text/html", "/simple/pkg/", `<a href="https://files.pythonhosted.org/packages/pkg-1.0.0.tar.gz">old</a><a href="https://files.pythonhosted.org/packages/pkg-1.0.0-py3-none-any.whl">new</a>`, 1},
		{"simple_json", "application/vnd.pypi.simple.v1+json", "/simple/pkg/", fmt.Sprintf(`{"files":[{"url":"https://files.pythonhosted.org/packages/pkg-1.0.0.tar.gz","upload-time":"2020-01-01T00:00:00Z"},{"url":"https://files.pythonhosted.org/packages/pkg-1.0.0-py3-none-any.whl","upload-time":%q}]}`, fresh), 0},
		{"json_api", "application/json", "/pypi/pkg/json", api, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var supplemental atomic.Int32
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tc.path {
					w.Header().Set("Content-Type", tc.ctype)
					_, _ = fmt.Fprint(w, tc.doc)
					return
				}
				supplemental.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, api)
			}))
			defer up.Close()
			h := NewHandler(HandlerConfig{Adapter: adapters.NewPyPIAdapter([]string{up.URL}), Filter: supplychain.NewFilter(config.SupplyChainConfig{Mode: "enforce", MinAgeHours: 24}, nil), Logger: zerolog.Nop()})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			require.Equal(t, 200, w.Code)
			require.Contains(t, w.Body.String(), "/packages/pkg-1.0.0.tar.gz")
			require.NotContains(t, w.Body.String(), "/packages/pkg-1.0.0-py3-none-any.whl")
			require.NotContains(t, w.Body.String(), "files.pythonhosted.org")
			require.Equal(t, tc.supplement, supplemental.Load())
		})
	}
}
