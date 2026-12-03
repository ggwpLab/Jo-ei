package proxy_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/config"
	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/proxy"
	"github.com/ggwpLab/Jo-ei/internal/proxy/adapters"
	"github.com/ggwpLab/Jo-ei/internal/scanner"
	"github.com/ggwpLab/Jo-ei/internal/supplychain"
)

type disconnectAV struct {
	started chan struct{}
	release <-chan struct{}
	result  gate.AVResult
	err     error
	calls   atomic.Int32
}

func (s *disconnectAV) Scan(ctx context.Context, _ string) (*gate.AVResult, error) {
	s.calls.Add(1)
	if s.started != nil {
		close(s.started)
		select {
		case <-s.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return &s.result, s.err
}

func TestClientDisconnect_FinishesArtifactWork(t *testing.T) {
	for _, stage := range []string{"download", "scan"} {
		for _, outcome := range []string{"clean", "malware", "incomplete", "scanner_error", "partial"} {
			t.Run(stage+"/"+outcome, func(t *testing.T) {
				started, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{}, 2)
				var downloads atomic.Int32
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasPrefix(r.URL.Path, "/pypi/") {
						_, _ = io.WriteString(w, `{"urls":[{"filename":"pkg-1.0.0-py3-none-any.whl","upload_time_iso_8601":"2020-01-01T00:00:00Z"}]}`)
						return
					}
					downloads.Add(1)
					w.Header().Set("Content-Length", "11")
					_, _ = io.WriteString(w, "wheel-")
					w.(http.Flusher).Flush()
					if stage == "download" {
						close(started)
						<-release
					}
					if outcome != "partial" {
						_, _ = io.WriteString(w, "bytes")
					}
				}))
				defer up.Close()
				av := &disconnectAV{result: gate.AVResult{Clean: outcome != "malware", Incomplete: outcome == "incomplete"}}
				if outcome == "scanner_error" {
					av.err = errors.New("scanner unavailable")
				}
				if stage == "scan" && outcome != "partial" {
					av.started, av.release = started, release
				}
				if stage == "scan" && outcome == "partial" {
					close(started)
				}
				fc := newFakeCache()
				temp := t.TempDir()
				h := proxy.NewHandler(proxy.HandlerConfig{Adapter: adapters.NewPyPIAdapter([]string{up.URL}), Filter: supplychain.NewFilter(config.SupplyChainConfig{Mode: "enforce", MinAgeHours: 24}, nil), Cache: fc, Logger: zerolog.Nop(), AVScanner: av, TempDir: temp})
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
				ctx := <-incoming
				select {
				case <-started:
				case <-time.After(5 * time.Second):
					t.Fatal("work did not start")
				}
				require.NoError(t, conn.Close())
				select {
				case <-ctx.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("client context did not cancel")
				}
				close(release)
				select {
				case <-completed:
				case <-time.After(5 * time.Second):
					t.Fatal("artifact work did not finish")
				}
				ref := &gate.PackageRef{Ecosystem: "pypi", Name: "pkg", Version: "1.0.0", Classifier: "pkg-1.0.0-py3-none-any.whl"}
				entry, found := fc.Get(ref)
				require.Equal(t, outcome == "clean", found)
				if found {
					defer fc.Invalidate(ref)
					body, err := os.ReadFile(entry.ArtifactPath)
					require.NoError(t, err)
					require.Equal(t, "wheel-bytes", string(body))
					require.True(t, entry.ScanClean)
					resp, err := http.Get(srv.URL + "/packages/pkg-1.0.0-py3-none-any.whl")
					require.NoError(t, err)
					defer resp.Body.Close()
					require.Equal(t, "HIT", resp.Header.Get("X-Joei-Cache"))
					require.Equal(t, int32(1), downloads.Load())
					require.Equal(t, int32(1), av.calls.Load())
				}
				files, err := os.ReadDir(temp)
				require.NoError(t, err)
				require.Empty(t, files)
			})
		}
	}
}

func TestWorkGroup_ShutdownCancelsCacheRecheck(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	work := proxy.NewWorkGroup()
	defer work.Shutdown(context.Background())
	defer close(release)
	fc := newFakeCache()
	ref := &gate.PackageRef{Ecosystem: "pypi", Name: "pkg", Version: "1.0.0", Classifier: "pkg-1.0.0-py3-none-any.whl"}
	file, err := os.CreateTemp(t.TempDir(), "checked")
	require.NoError(t, err)
	_, err = file.WriteString("checked")
	require.NoError(t, err)
	require.NoError(t, file.Close())
	require.NoError(t, fc.Put(ref, file.Name(), true, ""))
	defer fc.Invalidate(ref)
	require.NoError(t, fc.MarkMalwareChecked(ref, time.Now().Add(-48*time.Hour)))
	h := proxy.NewHandler(proxy.HandlerConfig{Adapter: adapters.NewPyPIAdapter(nil), Cache: fc, Logger: zerolog.Nop(), Work: work, MalwareRecheckTTL: time.Hour, AVScanner: &disconnectAV{started: started, release: release, result: gate.AVResult{Clean: true}}})
	finished := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/packages/pkg-1.0.0-py3-none-any.whl", nil))
		close(finished)
	}()
	<-started
	deadline, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- work.Shutdown(deadline) }()
	select {
	case err := <-stopped:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(time.Second):
		t.Fatal("cache recheck ignored shutdown cancellation")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("cache recheck did not join")
	}
}

func TestWorkGroup_ShutdownCancelsRealAVSockets(t *testing.T) {
	for _, engine := range []string{"clamav", "icap"} {
		t.Run(engine, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			accepted := make(chan net.Conn, 1)
			go func() {
				conn, err := listener.Accept()
				if err == nil {
					accepted <- conn
				}
			}()
			var av gate.AVScanner
			if engine == "clamav" {
				av, err = scanner.NewClamAVScanner("tcp:"+listener.Addr().String(), 3*time.Second)
			} else {
				av, err = scanner.NewICAPScanner("tcp:"+listener.Addr().String(), "av", 3*time.Second)
			}
			require.NoError(t, err)
			up := makeUpstream(t, "pkg", "1.0.0", 72)
			defer up.Close()
			work, fc := proxy.NewWorkGroup(), newFakeCache()
			temp := t.TempDir()
			h := proxy.NewHandler(proxy.HandlerConfig{Adapter: adapters.NewPyPIAdapter([]string{up.URL}), Cache: fc, Filter: supplychain.NewFilter(config.SupplyChainConfig{Mode: "off"}, nil), AVScanner: av, Work: work, TempDir: temp, Logger: zerolog.Nop()})
			finished := make(chan struct{})
			go func() {
				h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/packages/pkg-1.0.0-py3-none-any.whl", nil))
				close(finished)
			}()
			conn := <-accepted
			defer conn.Close()
			// Read some protocol bytes so cancellation occurs after the connection opens.
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
			_, err = conn.Read(make([]byte, 1024))
			require.NoError(t, err)
			deadline, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
			defer cancel()
			stopped := make(chan error, 1)
			go func() { stopped <- work.Shutdown(deadline) }()
			var late bool
			select {
			case err := <-stopped:
				require.ErrorIs(t, err, context.DeadlineExceeded)
			case <-time.After(500 * time.Millisecond):
				late = true
				conn.Close()
				<-stopped
			}
			<-finished
			require.False(t, late, "shutdown waited for AV socket timeout")
			ref, ok := adapters.NewPyPIAdapter(nil).NormalizeRequest(httptest.NewRequest("GET", "/packages/pkg-1.0.0-py3-none-any.whl", nil))
			require.True(t, ok)
			_, found := fc.Get(ref)
			require.False(t, found)
			files, err := os.ReadDir(temp)
			require.NoError(t, err)
			require.Empty(t, files)
		})
	}
}
