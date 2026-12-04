package proxy

import (
	"context"
	"net/http"
	"sync"
)

// WorkGroup owns accepted work independently of client connections.
type WorkGroup struct {
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	stopping bool
	active   int
	once     sync.Once
	done     chan struct{}
}

func NewWorkGroup() *WorkGroup {
	ctx, cancel := context.WithCancel(context.Background())
	return &WorkGroup{ctx: ctx, cancel: cancel, done: make(chan struct{})}
}

// Start preserves request values, but only service shutdown cancels the lease.
func (g *WorkGroup) Start(client context.Context) (context.Context, func(), bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopping {
		return nil, nil, false
	}
	g.active++
	ctx, cancel := context.WithCancel(context.WithoutCancel(client))
	stop := context.AfterFunc(g.ctx, cancel)
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			stop()
			cancel()
			g.mu.Lock()
			defer g.mu.Unlock()
			g.active--
			if g.stopping && g.active == 0 {
				close(g.done)
			}
		})
	}, true
}

// Shutdown drains accepted work, cancels it on expiry, and joins its users
// before the caller can close cache/scanner dependencies.
func (g *WorkGroup) Shutdown(ctx context.Context) error {
	g.once.Do(func() {
		g.mu.Lock()
		g.stopping = true
		if g.active == 0 {
			close(g.done)
		}
		g.mu.Unlock()
	})
	select {
	case <-g.done:
		g.cancel()
		return nil
	default:
	}
	select {
	case <-g.done:
		g.cancel()
		return nil
	case <-ctx.Done():
		g.cancel()
		<-g.done
		return ctx.Err()
	}
}

// connectedWriter suppresses responses after the initiating client leaves.
type connectedWriter struct {
	http.ResponseWriter
	client context.Context
}

func (w *connectedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *connectedWriter) WriteHeader(status int) {
	if w.client.Err() == nil {
		w.ResponseWriter.WriteHeader(status)
	}
}
func (w *connectedWriter) Write(p []byte) (int, error) {
	if w.client.Err() != nil {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}
