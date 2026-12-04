package proxy_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/config"
	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/proxy"
	"github.com/ggwpLab/Jo-ei/internal/proxy/adapters"
	"github.com/ggwpLab/Jo-ei/internal/supplychain"
)

func TestRecorder_UpstreamOutcomes(t *testing.T) {
	for _, metadata := range []bool{false, true} {
		for _, tc := range []struct{ upstream, status, events int }{
			{404, 404, 0}, {429, 429, 0}, {500, 502, 1}, {503, 503, 1},
		} {
			t.Run(fmt.Sprintf("metadata=%t/status=%d", metadata, tc.upstream), func(t *testing.T) {
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if !metadata && strings.HasPrefix(r.URL.Path, "/pypi/") {
						_, _ = w.Write([]byte(`{"urls":[{"filename":"pkg-1.0.0-py3-none-any.whl","upload_time_iso_8601":"2020-01-01T00:00:00Z"}]}`))
						return
					}
					w.WriteHeader(tc.upstream)
				}))
				defer up.Close()
				var logs bytes.Buffer
				recorder := &fakeRecorder{}
				h := proxy.NewHandler(proxy.HandlerConfig{
					Adapter: adapters.NewPyPIAdapter([]string{up.URL}),
					Filter:  supplychain.NewFilter(config.SupplyChainConfig{Mode: "enforce", MinAgeHours: 24}, nil),
					Cache:   newFakeCache(), Logger: zerolog.New(&logs), Recorder: recorder,
				})
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/packages/pkg-1.0.0-py3-none-any.whl", nil))
				require.Equal(t, tc.status, w.Code)
				assert.Len(t, recorder.events, tc.events)
				assert.Contains(t, logs.String(), `"status":`+fmt.Sprint(tc.status))
				if tc.events > 0 {
					assert.Equal(t, gate.VerdictError, recorder.events[0].Verdict)
				}
			})
		}
	}
}
