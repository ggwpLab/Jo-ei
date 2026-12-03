package proxy_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ggwpLab/Jo-ei/internal/logx"
	"github.com/ggwpLab/Jo-ei/internal/proxy"
)

func TestWorkGroup_DetachesClientAndPreservesValues(t *testing.T) {
	g := proxy.NewWorkGroup()
	client, cancel := context.WithCancel(logx.WithRequestID(context.Background(), "work-request"))
	ctx, done, ok := g.Start(client)
	require.True(t, ok)
	cancel()
	require.NoError(t, ctx.Err())
	require.Equal(t, "work-request", logx.RequestID(ctx))
	done()
	require.NoError(t, g.Shutdown(context.Background()))
	_, _, ok = g.Start(context.Background())
	require.False(t, ok)
}

func TestWorkGroup_ShutdownCancelsAndJoinsAtDeadline(t *testing.T) {
	g := proxy.NewWorkGroup()
	ctx, done, ok := g.Start(context.Background())
	require.True(t, ok)
	joined := make(chan struct{})
	go func() { <-ctx.Done(); close(joined); done() }()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, g.Shutdown(shutdown), context.DeadlineExceeded)
	select {
	case <-joined:
	default:
		t.Fatal("shutdown returned before worker joined")
	}
}

func TestWorkGroup_EmptyDrainAfterDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, proxy.NewWorkGroup().Shutdown(ctx))
}
