package proxy

import (
	"context"
	"net/http"
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/logx"
)

type metadataDecisions struct {
	ctx     context.Context
	policy  gate.PolicyDecider
	filter  gate.SCFilter
	holds   map[string]gate.Event
	expires time.Time
}

func newMetadataDecisions(ctx context.Context, policy gate.PolicyDecider, filter gate.SCFilter) *metadataDecisions {
	return &metadataDecisions{ctx: ctx, policy: policy, filter: filter, holds: make(map[string]gate.Event)}
}

func (d *metadataDecisions) Decide(ref *gate.PackageRef, published time.Time) bool {
	if d.policy != nil {
		if decision := d.policy.Evaluate(ref, &gate.ScanResult{}); !decision.Allowed && decision.Reason == gate.ReasonDenylisted {
			return false
		}
	}
	if published.IsZero() || d.filter == nil {
		return true
	}
	result := d.filter.Check(d.ctx, ref, &gate.PackageMetadata{PublishedAt: published})
	if !result.Allowed && !result.BlockUntil.IsZero() {
		if d.expires.IsZero() || result.BlockUntil.Before(d.expires) {
			d.expires = result.BlockUntil
		}
		key := ref.Ecosystem + "/" + ref.Name + "@" + ref.Version
		if prior, ok := d.holds[key]; !ok || result.BlockUntil.After(prior.BlockUntil) {
			d.holds[key] = gate.Event{Ecosystem: ref.Ecosystem, Package: ref.Name, Version: ref.Version, Verdict: gate.VerdictBlock, Gate: gate.GateSupply, Reason: result.Reason, Source: "metadata", HTTPStatus: http.StatusLocked, BlockedBy: []string{"supply_chain"}, PublishedAt: result.PublishedAt, BlockUntil: result.BlockUntil}
		}
	}
	return result.Allowed
}

func (d *metadataDecisions) ExpiresAt() time.Time { return d.expires }

func (d *metadataDecisions) Events(now time.Time) []gate.Event {
	keys := make([]string, 0, len(d.holds))
	for key := range d.holds {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	events := make([]gate.Event, 0, len(keys))
	for _, key := range keys {
		ev := d.holds[key]
		ev.Time = now
		ev.RequestID = uuid.NewString()
		events = append(events, ev)
	}
	return events
}

func (d *metadataDecisions) versionDecider(mref *gate.MetadataRef, undated *int) gate.VersionDecider {
	return func(version string, published time.Time) bool {
		if published.IsZero() {
			*undated++
		}
		return d.Decide(&gate.PackageRef{Ecosystem: mref.Ecosystem, Name: mref.Name, Version: version}, published)
	}
}

func (h *Handler) recordMetadataHolds(ctx context.Context, d *metadataDecisions) {
	if h.metadataBuild != nil {
		h.metadataBuild.events = append(h.metadataBuild.events, d.Events(time.Now())...)
		h.metadataBuild.expires = d.ExpiresAt()
		return
	}
	for _, ev := range d.Events(time.Now()) {
		h.recordMetadataEvent(ctx, ev)
	}
}

func (h *Handler) recordMetadataEvent(ctx context.Context, ev gate.Event) {
	h.logMetadataEvent(ctx, ev)
	if h.cfg.Recorder != nil {
		h.cfg.Recorder.Record(ev)
	}
}

func (h *Handler) logMetadataEvent(ctx context.Context, ev gate.Event) {
	logx.Outcome(logx.Logger(ctx, h.metaLog).With().Str("event_id", ev.RequestID).Str("ecosystem", ev.Ecosystem).Str("package", ev.Package).Str("version", ev.Version).Logger(), ev)
}
