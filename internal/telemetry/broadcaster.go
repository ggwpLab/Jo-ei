package telemetry

import (
	"sync"

	"github.com/ggwpLab/Jo-ei/internal/gate"
)

// subscriberBuffer is the per-subscriber channel depth. A subscriber whose
// channel is full misses events rather than stalling the publisher.
const subscriberBuffer = 16

// Broadcaster fans out events to live subscribers (SSE handlers).
// Publish never blocks.
type Broadcaster struct {
	mu     sync.Mutex
	subs   map[chan gate.Event]struct{}
	scans  map[string]gate.Event
	closed bool
}

// NewBroadcaster creates an empty Broadcaster.
func NewBroadcaster() *Broadcaster {
	return &Broadcaster{subs: map[chan gate.Event]struct{}{}, scans: map[string]gate.Event{}}
}

// TrackScan publishes live progress separately from committed verdicts. The
// caller removes it even when the outcome is an unrecorded metadata response.
func (b *Broadcaster) TrackScan(ev gate.Event) func() {
	b.mu.Lock()
	b.scans[ev.RequestID] = ev
	b.mu.Unlock()
	b.Publish(ev)
	return func() {
		b.mu.Lock()
		delete(b.scans, ev.RequestID)
		b.mu.Unlock()
	}
}

// Scans restores ongoing work on a console reload, without paging it into history.
func (b *Broadcaster) Scans() []gate.Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]gate.Event, 0, len(b.scans))
	for _, ev := range b.scans {
		out = append(out, ev)
	}
	return out
}

// Subscribe registers a subscriber. The returned cancel func releases it and
// closes the channel; calling cancel more than once is safe.
func (b *Broadcaster) Subscribe() (<-chan gate.Event, func()) {
	ch := make(chan gate.Event, subscriberBuffer)
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		close(ch)
		return ch, func() {}
	}
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	cancel := func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if _, ok := b.subs[ch]; ok {
			delete(b.subs, ch)
			close(ch)
		}
	}
	return ch, cancel
}

// Close ends every subscription, which ends the SSE streams reading them, and
// makes later subscriptions start closed. It is a server shutdown hook: an
// open console tab would otherwise hold the drain until its deadline. Safe to
// call more than once.
func (b *Broadcaster) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	for ch := range b.subs {
		delete(b.subs, ch)
		close(ch)
	}
}

// Publish delivers ev to every subscriber with buffer room; slow subscribers
// lose the event so the proxy data path never stalls.
func (b *Broadcaster) Publish(ev gate.Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// Hub records to Store; its writer publishes only confirmed commits.
type Hub struct {
	store *Store
}

// NewHub binds post-commit publication before traffic is admitted.
func NewHub(store *Store, b *Broadcaster) *Hub {
	store.writer.mu.Lock()
	store.writer.publish = b.Publish
	store.writer.mu.Unlock()
	return &Hub{store: store}
}

// Record implements gate.Recorder.
func (h *Hub) Record(ev gate.Event) {
	h.store.Record(ev)
}
