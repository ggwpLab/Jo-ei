package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/config"
	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/health"
	"github.com/ggwpLab/Jo-ei/internal/policy"
	"github.com/ggwpLab/Jo-ei/internal/settings"
	"github.com/ggwpLab/Jo-ei/internal/storage"
	"github.com/ggwpLab/Jo-ei/internal/telemetry"
	"github.com/ggwpLab/Jo-ei/internal/users"
)

func TestPublicLookup_RealRootAndConsoleLock(t *testing.T) {
	for _, locked := range []bool{false, true} {
		t.Run(map[bool]string{false: "unlocked", true: "locked"}[locked], func(t *testing.T) {
			db, err := storage.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			defer db.Close()
			userStore, err := users.New(db)
			require.NoError(t, err)
			require.NoError(t, userStore.Create(users.User{Username: "operator", PasswordHash: "h", Role: users.RoleOperator, Disabled: locked}))
			prefs, err := settings.New(db)
			require.NoError(t, err)
			store, err := telemetry.Open(db, 30, 365, zerolog.Nop())
			require.NoError(t, err)
			defer store.Close()
			store.Record(gate.Event{RequestID: "known", Time: time.Now(), Ecosystem: "npm", Package: "pkg", Version: "1", Verdict: "BLOCK", Gate: "cve", Reason: "cve_found"})
			require.NoError(t, store.Flush(t.Context()))
			cfg := &config.Config{}
			cfg.Console.Auth.JWTSecret = strings.Repeat("x", 32)
			monitor := health.NewMonitor(time.Hour, time.Second)
			root, err := buildRootHandler(consoleDeps{cfg: cfg, db: db, settings: prefs, store: store, broadcaster: telemetry.NewBroadcaster(), policy: policy.NewRuntime(config.SupplyChainConfig{Mode: "off"}, config.CVEConfig{BlockOn: "HIGH"}, config.PolicyProfile{}, nil), health: monitor, logger: zerolog.Nop(), serverLog: zerolog.Nop()}, http.NotFoundHandler())
			require.NoError(t, err)
			for _, path := range []string{"/lookup/", "/lookup/api/result?ecosystem=npm&name=pkg&version=1", "/lookup/api/result?ecosystem=npm&name=missing&version=1"} {
				w := httptest.NewRecorder()
				root.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
				require.Equal(t, 200, w.Code, path)
				if strings.Contains(path, "name=pkg") {
					require.Contains(t, w.Body.String(), `"verdict":"BLOCK"`)
				}
				if strings.Contains(path, "name=missing") {
					require.JSONEq(t, `{"found":false}`, w.Body.String())
				}
				require.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
			}
			w := httptest.NewRecorder()
			root.ServeHTTP(w, httptest.NewRequest("GET", "/api/requests", nil))
			require.NotEqual(t, 200, w.Code)
		})
	}
}
