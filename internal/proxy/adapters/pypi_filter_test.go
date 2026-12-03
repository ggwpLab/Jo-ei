package adapters

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/gate"
)

func TestPyPIFilter_AllRejectedKeepsOnlySafeLinks(t *testing.T) {
	for _, doc := range []string{
		`<a href="/packages/pkg-1.0.tar.gz">file</a><a href="https://evil.invalid/other/pkg.whl">unsafe</a>`,
		`{"files":[{"url":"/packages/pkg-1.0.tar.gz","upload-time":"2026-01-01T00:00:00Z"},{"url":"https://evil.invalid/other/pkg.whl"}],"unknown":{"number":1234567890123456789}}`,
	} {
		ctype := "text/html"
		if strings.HasPrefix(doc, "{") {
			ctype = "application/json"
		}
		a := NewPyPIAdapter(nil)
		out, err := a.FilterIndex(context.Background(), []byte(doc), ctype, "/simple/pkg/", 1024, func(*gate.PackageRef, time.Time) bool { return false })
		require.NoError(t, err)
		require.Contains(t, string(out.Body), "../../packages/pkg-1.0.tar.gz")
		require.NotContains(t, string(out.Body), "evil.invalid")
		if ctype == "application/json" {
			require.Contains(t, string(out.Body), "1234567890123456789")
		}
	}
}

func TestPyPIFilter_SupplementsOnceWithMirrorFallback(t *testing.T) {
	doc := `<a href="/packages/pkg-1.0.tar.gz">a</a><a href="/packages/pkg-2.0.tar.gz">b</a>`
	for _, tc := range []struct {
		name, reply string
		limit       int64
		wantDates   int
	}{
		{"valid", `{"releases":{"1.0":[{"url":"/packages/pkg-1.0.tar.gz","upload_time_iso_8601":"2020-01-01T00:00:00Z"}],"2.0":[{"url":"/packages/pkg-2.0.tar.gz","upload_time_iso_8601":"2020-02-01T00:00:00Z"}]}}`, 1024, 2},
		{"oversized", `{"urls":[]}`, 2, 0},
		{"malformed", `not json`, 1024, 0},
		{"invalid_date", `{"urls":[{"url":"/packages/pkg-1.0.tar.gz","upload_time_iso_8601":"not a date"}]}`, 1024, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first, second atomic.Int32
			bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { first.Add(1); w.WriteHeader(500) }))
			defer bad.Close()
			good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "/pypi/pkg/json", r.URL.Path)
				second.Add(1)
				_, _ = fmt.Fprint(w, tc.reply)
			}))
			defer good.Close()
			a := NewPyPIAdapter([]string{bad.URL, good.URL})
			known := 0
			out, err := a.FilterIndex(context.Background(), []byte(doc), "text/html", "/simple/pkg/", tc.limit, func(ref *gate.PackageRef, date time.Time) bool {
				require.Equal(t, "pkg", ref.Name)
				require.NotEmpty(t, ref.Classifier)
				if !date.IsZero() {
					known++
				}
				return true
			})
			require.NoError(t, err)
			require.Equal(t, tc.wantDates, known)
			require.Equal(t, int32(1), first.Load())
			require.Equal(t, int32(1), second.Load())
			require.Contains(t, string(out.Body), "pkg-1.0.tar.gz")
			require.Contains(t, string(out.Body), "pkg-2.0.tar.gz")
		})
	}
}
