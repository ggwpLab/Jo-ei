package dockerproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sync/singleflight"

	"github.com/ggwpLab/Jo-ei/internal/cache"
	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/logx"
	"github.com/ggwpLab/Jo-ei/internal/upstream"
)

// Passthrough reasons: manifests served without gating because they carry no
// scannable image content. A multi-arch index lists per-platform child
// manifests (each gated on its own request); an attestation manifest's "layers"
// are in-toto JSON (SBOM/provenance), not a filesystem.
const (
	reasonIndexPassthrough       = "index_passthrough" // #nosec G101 -- verdict reason labels, not credentials
	reasonAttestationPassthrough = "attestation_passthrough"
)

// errManifestNotFound marks an Evaluate failure where every upstream answered
// 404/410 for the manifest itself. Only the manifest fetch wraps it: a missing
// config or layer blob of an existing manifest stays a plain gate failure.
var errManifestNotFound = errors.New("manifest not found on any upstream")

// isPassthroughReason reports whether a cached verdict reason denotes an
// un-gated passthrough (index or attestation) rather than a real gate decision.
func isPassthroughReason(reason string) bool {
	return reason == reasonIndexPassthrough || reason == reasonAttestationPassthrough
}

// GateVerdict is the per-image decision produced by the manifest gate.
type GateVerdict struct {
	Allowed      bool
	Reason       string // "ok" | "index_passthrough" | "attestation_passthrough" | "cve_found" | "denylisted" | "malware_found" | supply-chain reason
	BlockedBy    string // "supply_chain" | "cve" | "denylist" | "malware" (empty when allowed)
	Findings     []gate.CVEFinding
	ManifestPath string // cached manifest body (allowed only)
	ContentType  string
	PublishedAt  time.Time
	BlockUntil   time.Time // non-zero only for supply-chain holds (drives the quarantine view)
	// Passthrough is true when the served manifest was not gated because it has
	// no scannable image content (a multi-arch index, or an attestation
	// manifest). The real image content is gated when the client requests the
	// concrete platform image manifest by digest.
	Passthrough bool
	// FromCache is true when this verdict was served from a previously cached
	// gate decision rather than freshly evaluated. The handler records it as a
	// CACHE event so repeat pulls are distinguishable from first-time passes.
	FromCache bool
}

type gateDeps struct {
	adapter       *Adapter
	scanner       ImageScanner
	av            gate.AVScanner
	filter        gate.SCFilter
	policy        gate.PolicyDecider
	store         *verdictStore
	tags          *tagIndex
	maxLayerBytes int64
	// recheckTTL: a cached verdict older than this is re-evaluated by the full
	// gate before being trusted (min of the enabled per-gate TTLs; 0 = never).
	recheckTTL time.Duration
	malwareTTL time.Duration
	// tempDir holds layers and manifests while they are checked ("" =
	// os.TempDir()).
	tempDir string
	logger  zerolog.Logger
}

type manifestGate struct {
	gateDeps
	// flights coalesces concurrent scan pipelines for one repo@digest: N
	// parallel pulls of the same image (first pull or expired verdict) run
	// the supply-chain/Trivy/ClamAV pipeline once and share the verdict.
	flights singleflight.Group
}

func newManifestGate(d gateDeps) *manifestGate {
	d.logger = d.logger.With().Str("component", "docker").Str("ecosystem", "docker").Logger()
	return &manifestGate{gateDeps: d}
}

// log returns the gate's logger carrying the request ID of ctx, if any.
func (g *manifestGate) log(ctx context.Context) *zerolog.Logger {
	l := logx.Logger(ctx, g.logger)
	return &l
}

// Evaluate runs the gate for repo:ref. It returns the canonical manifest
// digest and the verdict. A multi-arch index is passed through un-gated (it has
// no image content; the client then requests a concrete child manifest by
// digest, which is gated on its own request).
//
// A cached verdict is trusted as-is while it is fresher than recheckTTL. Once
// it expires, the full gate re-runs (manifest fetch, passthrough checks,
// supply-chain, Trivy, ClamAV) rather than trusting the stale entry outright —
// this is what lets a newly-blocking CVE or malware signature evict a
// previously-clean image. If that re-run then hits an infrastructure error
// (Trivy/ClamAV/verdict-store failure), the expired verdict is kept as
// staleVerdict and served instead of failing the pull (see staleOr).
// FetchManifest failures fail closed for tag refs (resolution needs the
// upstream) and for digest refs with no cached verdict; a digest ref whose
// verdict merely expired degrades to that stale verdict instead.
func (g *manifestGate) Evaluate(ctx context.Context, repo, ref string) (string, GateVerdict, error) {
	// By-digest fast path: a digest ref IS the canonical cache key, so a
	// cached verdict can be consulted before touching the upstream at all. A
	// fresh verdict — clean or blocked — is served straight from the cache
	// (repeat pulls skip the upstream round-trip and survive registry
	// outages). An expired verdict is remembered so an unreachable upstream
	// degrades to the stale verdict instead of failing the pull. Tag refs
	// always resolve against the upstream. Supply-chain blocks are never
	// cached, so isStaleSupplyBlock entries fall through to a fresh
	// evaluation exactly as in the post-fetch check below.
	var offlineStale *GateVerdict
	if isDigestRef(ref) {
		if v, fresh, ok := g.cachedVerdict(repo, ref, nil, ""); ok {
			if fresh {
				return ref, v, nil
			}
			offlineStale = &v
		}
	}

	// Fetch the raw manifest for ref (tag or digest); indexes are not resolved
	// server-side, so the client's own platform choice drives what gets gated.
	manifestBody, contentType, digest, err := g.adapter.FetchManifest(ctx, repo, ref)
	if err != nil {
		if offlineStale != nil {
			ev := g.log(ctx).Warn().Err(err).Str("package", repo).Str("digest", ref)
			if atts, ok := upstream.AttemptsFrom(err); ok {
				ev = ev.Array("upstream_attempts", atts)
			}
			ev.Msg("upstream unreachable; serving stale cached verdict for by-digest pull")
			return ref, *offlineStale, nil
		}
		if atts, ok := upstream.AttemptsFrom(err); ok && atts.AllNotFound() {
			return "", GateVerdict{}, fmt.Errorf("resolving manifest %s:%s: %w: %w", repo, ref, errManifestNotFound, err)
		}
		return "", GateVerdict{}, fmt.Errorf("resolving manifest %s:%s: %w", repo, ref, err)
	}

	// When a multi-arch index is requested by tag, remember each child platform
	// digest → tag so the gated by-digest pull that follows can be recorded
	// against the human tag rather than the opaque child digest. Done before the
	// cache check so the (in-memory) map stays warm even when the index verdict
	// is served from the (on-disk) cache or after a restart.
	if g.tags != nil && isIndexMediaType(contentType) && !isDigestRef(ref) {
		g.tags.rememberChildren(repo, ref, manifestBody)
	}

	// Cached verdict? Supply-chain blocks are intentionally never cached (step 1
	// below): they are time-based and must be re-evaluated each pull. Ignore a
	// stale supply-chain block left in the on-disk store by an older build —
	// the store persists only clean+reason, not block_until, so restoring it
	// would block the image with a zero block_until (never shown in the
	// quarantine view) and would keep blocking it even after it matured. Fall
	// through to a fresh evaluation instead.
	// staleVerdict holds an expired cached verdict: the gate below re-evaluates
	// from scratch, but an infrastructure failure (Trivy/ClamAV/verdict-store
	// down) falls back to serving it — mirroring the package path's serve-stale
	// rule — instead of failing the pull. nil when there was no cached verdict.
	var staleVerdict *GateVerdict
	cached, fresh, usable := g.cachedVerdict(repo, digest, manifestBody, contentType)
	if usable {
		if fresh {
			return digest, cached, nil
		}
		staleVerdict = &cached
		g.log(ctx).Debug().Str("package", repo).Str("digest", digest).
			Msg("cached verdict expired; re-running the gate")
	}

	// Multi-arch index: pass through un-gated. It lists per-platform child
	// manifests only; the client selects a platform and requests that child by
	// digest, which reaches Evaluate again as a concrete manifest and is gated.
	if isIndexMediaType(contentType) {
		return g.passthrough(ctx, repo, digest, manifestBody, contentType, reasonIndexPassthrough)
	}

	// An attestation manifest (every layer an in-toto statement: SBOM,
	// provenance) passes through un-gated: Trivy/ClamAV cannot scan it and it
	// carries no executable content. Everything else is gated — including a
	// manifest with a layer type this proxy does not recognise, which a client
	// may still unpack. The real platform image manifests of an index are
	// gated on their own requests.
	if isAttestationManifest(manifestBody) {
		return g.passthrough(ctx, repo, digest, manifestBody, contentType, reasonAttestationPassthrough)
	}

	// Coalesce the scan pipeline per digest. The leader's ref labels the
	// policy lookups for every waiter (refs for one digest differ only
	// between a tag and its digest form; docker allow/deny entries are
	// repo-level in practice). Even a partial cache needs cascade eviction
	// on a new block, although it cannot serve as a stale fallback.
	flightCtx := context.WithoutCancel(ctx)
	cascadeOnBlock := cached.FromCache
	res, err, _ := g.flights.Do(repo+"@"+digest, func() (any, error) {
		v, perr := g.runPipeline(flightCtx, repo, ref, digest, manifestBody, contentType, cascadeOnBlock)
		if perr != nil {
			return nil, perr
		}
		return v, nil
	})
	if err != nil {
		return g.staleOr(ctx, digest, staleVerdict, err)
	}
	return digest, res.(GateVerdict), nil
}

// runPipeline is the gate's scan pipeline for one concrete image manifest:
// supply-chain check, Trivy+policy, ClamAV over config+layers, verdict store
// write. Runs once per coalesced flight. cascadeOnBlock evicts the image's
// blobs when a previously cached verdict turns into a block.
func (g *manifestGate) runPipeline(ctx context.Context, repo, ref, digest string, manifestBody []byte, contentType string, cascadeOnBlock bool) (GateVerdict, error) {
	pkgRef := &gate.PackageRef{Ecosystem: "docker", Name: repo, Version: ref}

	// Parse manifest → config.created + config digest + layer digests.
	created, configDigest, layers, err := g.adapter.ImageConfig(ctx, repo, manifestBody)
	if err != nil {
		return GateVerdict{}, err
	}

	// 1. Supply-chain (config.created as the publish proxy).
	fr := g.filter.Check(ctx, pkgRef, &gate.PackageMetadata{PublishedAt: created})
	if !fr.Allowed {
		// A supply-chain hold is time-based: it expires when the image matures.
		// Do NOT cache it — re-evaluate on every pull so the block lifts on its
		// own, and so each pull records a fresh block event with a current
		// block_until for the quarantine view.
		return GateVerdict{
			Allowed:     false,
			Reason:      fr.Reason,
			BlockedBy:   "supply_chain",
			PublishedAt: fr.PublishedAt,
			BlockUntil:  fr.BlockUntil,
		}, nil
	}

	// 2. Trivy → policy (severity threshold + denylist).
	scan, err := g.scanner.ScanImage(ctx, g.imageRef(repo, digest))
	if err != nil {
		return GateVerdict{}, err
	}
	if g.policy != nil {
		decision := g.policy.Evaluate(pkgRef, &gate.ScanResult{
			Clean:    len(scan.Findings) == 0,
			Findings: scan.Findings,
		})
		if !decision.Allowed {
			by := "cve"
			if decision.Reason == gate.ReasonDenylisted {
				by = "denylist"
			}
			v := GateVerdict{Allowed: false, Reason: decision.Reason, BlockedBy: by, Findings: decision.Findings}
			_ = g.cacheVerdict(ctx, repo, digest, manifestBody, v)
			if cascadeOnBlock {
				g.evictBlobs(ctx, manifestBody)
			}
			return v, nil
		}
	}

	// 3. Cache every blob needed by a pull, scanning it when AV is enabled.
	blobs := layers
	if configDigest != "" {
		blobs = append([]string{configDigest}, layers...)
	}
	for _, b := range blobs {
		outcome, scanErr := g.scanLayer(ctx, repo, b)
		if scanErr != nil {
			return GateVerdict{}, scanErr
		}
		if outcome == layerIncomplete {
			// Blocked, but neither cached nor cascaded: nothing was found,
			// and the next pull should scan again (for example once the
			// engine's limits are raised).
			return GateVerdict{Allowed: false, Reason: gate.ReasonScanIncomplete, BlockedBy: gate.ReasonScanIncomplete}, nil
		}
		if outcome == layerInfected {
			v := GateVerdict{Allowed: false, Reason: "malware_found", BlockedBy: "malware"}
			_ = g.cacheVerdict(ctx, repo, digest, manifestBody, v)
			if cascadeOnBlock {
				g.evictBlobs(ctx, manifestBody)
			}
			return v, nil
		}
	}

	// Clean.
	v := GateVerdict{Allowed: true, Reason: "ok", PublishedAt: created, ContentType: contentType}
	if err := g.cacheVerdict(ctx, repo, digest, manifestBody, v); err != nil {
		return GateVerdict{}, err
	}
	if path, ok := g.store.GetManifestBody(repo, digest); ok {
		v.ManifestPath = path
	}
	return v, nil
}

// passthrough caches and returns an allowed, un-gated verdict for a manifest
// with no scannable image content (a multi-arch index or an attestation
// manifest). The body is cached so the subsequent serve is from cache.
func (g *manifestGate) passthrough(ctx context.Context, repo, digest string, manifestBody []byte, contentType, reason string) (string, GateVerdict, error) {
	v := GateVerdict{Allowed: true, Reason: reason, ContentType: contentType, Passthrough: true}
	if err := g.cacheVerdict(ctx, repo, digest, manifestBody, v); err != nil {
		return "", GateVerdict{}, err
	}
	if path, ok := g.store.GetManifestBody(repo, digest); ok {
		v.ManifestPath = path
	}
	return digest, v, nil
}

// layerOutcome is scanLayer's verdict for one blob.
type layerOutcome int

const (
	layerClean layerOutcome = iota
	layerInfected
	layerIncomplete // the engine could not scan it in full; not cached
)

func (g *manifestGate) scanLayer(ctx context.Context, repo, digest string) (layerOutcome, error) {
	if blob, found := g.store.GetBlob(digest); found {
		if !blob.ScanClean {
			return layerInfected, nil
		}
		if g.canServeBlob(blob) && !g.blobExpired(blob) {
			return layerClean, nil
		}
		return g.checkBlob(ctx, digest, blob.ArtifactPath, blob.ScanJSON != blobWithoutAV)
	}
	rc, size, err := g.adapter.FetchBlob(ctx, repo, digest)
	if err != nil {
		return layerClean, fmt.Errorf("fetching layer %s: %w", digest, err)
	}
	defer rc.Close()

	if g.maxLayerBytes > 0 && size > g.maxLayerBytes {
		// Oversized: fail-closed, cache as not-clean so repeats stay blocked.
		_ = g.store.PutBlob(digest, os.DevNull, false)
		return layerInfected, nil
	}

	tmp, err := os.CreateTemp(g.tempDir, "jo-ei-layer-*")
	if err != nil {
		return layerClean, fmt.Errorf("creating temp layer file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	limit := g.maxLayerBytes
	var written int64
	if limit > 0 {
		written, err = io.Copy(tmp, io.LimitReader(rc, limit+1))
	} else {
		written, err = io.Copy(tmp, rc)
	}
	tmp.Close()
	if err != nil {
		return layerClean, fmt.Errorf("buffering layer %s: %w", digest, err)
	}
	if limit > 0 && written > limit {
		_ = g.store.PutBlob(digest, os.DevNull, false)
		return layerInfected, nil
	}

	if g.av == nil {
		return layerClean, g.store.c.Put(blobRef(digest), tmpPath, true, blobWithoutAV)
	}
	return g.checkBlob(ctx, digest, tmpPath, false)
}

// A clean recheck only advances the timestamp, avoiding a copy of the layer.
func (g *manifestGate) checkBlob(ctx context.Context, digest, path string, recheck bool) (layerOutcome, error) {
	res, err := g.av.Scan(ctx, path)
	if err != nil {
		return layerClean, fmt.Errorf("AV scanning layer %s: %w", digest, err)
	}
	if res.Incomplete {
		g.log(ctx).Warn().Str("digest", digest).Str("signature", res.Signature).
			Msg("layer scan incomplete; blocking image")
		return layerIncomplete, nil
	}
	if !res.Clean {
		// A positive result must block even if writing the cache fails.
		_ = g.store.PutBlob(digest, os.DevNull, false)
		return layerInfected, nil
	}
	if recheck {
		return layerClean, g.store.c.MarkMalwareChecked(blobRef(digest), time.Now())
	}
	if err := g.store.PutBlob(digest, path, true); err != nil {
		return layerClean, fmt.Errorf("caching layer %s: %w", digest, err)
	}
	return layerClean, nil
}

// cacheVerdict writes the manifest body + verdict to the store under the digest.
func (g *manifestGate) cacheVerdict(_ context.Context, repo, digest string, manifestBody []byte, v GateVerdict) error {
	tmp, err := os.CreateTemp(g.tempDir, "jo-ei-manifest-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(manifestBody); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	tmp.Close()
	defer os.Remove(tmpPath)
	return g.store.PutImageVerdict(repo, digest, tmpPath, v.Allowed, v.Reason)
}

// imageRef builds the "<host>/<repo>@<digest>" string Trivy scans. The host is
// taken from the first upstream (scheme stripped).
func (g *manifestGate) imageRef(repo, digest string) string {
	host := hostFromUpstream(g.adapter.upstreams)
	return host + "/" + repo + "@" + digest
}

// staleOr returns the expired cached verdict when a re-evaluation hits an
// infrastructure error, so a scanner outage serves the last known verdict
// instead of failing the pull; without one it propagates the error (the
// handler fails closed with 5xx, unchanged first-pull behavior).
func (g *manifestGate) staleOr(ctx context.Context, digest string, stale *GateVerdict, err error) (string, GateVerdict, error) {
	if stale != nil {
		g.log(ctx).Warn().Err(err).Str("digest", digest).
			Msg("gate re-evaluation failed; serving stale cached verdict")
		return digest, *stale, nil
	}
	return "", GateVerdict{}, err
}

// evictBlobs removes the config/layer blob entries listed in manifestBody so a
// re-checked image that turned bad does not keep serving its bytes on direct
// blob requests. Best-effort: parse failures evict nothing.
func (g *manifestGate) evictBlobs(ctx context.Context, manifestBody []byte) {
	for _, d := range manifestBlobs(manifestBody) {
		if err := g.store.InvalidateBlob(d); err != nil {
			g.log(ctx).Warn().Err(err).Str("digest", d).Msg("cascade-evicting blob")
		}
	}
}

func manifestBlobs(body []byte) []string {
	var m struct {
		Config struct {
			Digest string `json:"digest"`
		} `json:"config"`
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return nil
	}
	digests := make([]string, 0, len(m.Layers)+1)
	if m.Config.Digest != "" {
		digests = append(digests, m.Config.Digest)
	}
	for _, l := range m.Layers {
		if l.Digest != "" {
			digests = append(digests, l.Digest)
		}
	}
	return digests
}

// cachedVerdict only permits stale fallback for complete pulls. A missing
// blob, or one never scanned by a now-enabled AV, requires the full gate.
func (g *manifestGate) cachedVerdict(repo, digest string, body []byte, contentType string) (v GateVerdict, fresh, usable bool) {
	v, checkedAt, found := g.store.GetImageVerdict(repo, digest)
	if !found || isStaleSupplyBlock(v.Allowed, v.Reason) {
		return GateVerdict{}, false, false
	}
	fresh = g.recheckTTL <= 0 || time.Since(checkedAt) <= g.recheckTTL
	if !v.Allowed {
		return v, fresh, true
	}
	if body == nil {
		// By digest we can skip resolution only with a known media type.
		var err error
		body, err = os.ReadFile(v.ManifestPath) // #nosec G304 G703 -- cache-owned path
		var m struct {
			MediaType string `json:"mediaType"`
		}
		if err != nil || json.Unmarshal(body, &m) != nil || m.MediaType == "" {
			return GateVerdict{}, false, false
		}
		contentType = m.MediaType
	}
	v.ContentType = contentType
	if v.Passthrough {
		return v, fresh, true
	}
	digests := manifestBlobs(body)
	if digests == nil {
		return v, false, false
	}
	for _, d := range digests {
		blob, ok := g.store.c.Peek(blobRef(d))
		if !ok || !g.canServeBlob(blob) {
			return v, false, false
		}
		// A shared layer may have been checked before this image.
		if g.blobExpired(blob) {
			fresh = false
		}
	}
	return v, fresh, true
}

func (g *manifestGate) canServeBlob(blob *cache.CacheEntry) bool {
	return blob.ScanClean && (g.av == nil || blob.ScanJSON != blobWithoutAV)
}

func (g *manifestGate) blobExpired(blob *cache.CacheEntry) bool {
	return g.av != nil && g.malwareTTL > 0 && time.Since(blob.LastMalwareCheck) > g.malwareTTL
}

// isStaleSupplyBlock reports whether a cached verdict is a supply-chain block.
// The current gate never caches these (a supply-chain hold is time-based; see
// Evaluate step 1), so such an entry can only have been written by an older
// build. The verdict store does not persist the block_until timestamp, so the
// entry must be re-evaluated rather than trusted.
func isStaleSupplyBlock(clean bool, reason string) bool {
	return !clean && blockedByForReason(reason) == "supply_chain"
}

func blockedByForReason(reason string) string {
	switch reason {
	case "malware_found":
		return "malware"
	case gate.ReasonDenylisted:
		return "denylist"
	case "cve_found":
		return "cve"
	default:
		return "supply_chain"
	}
}
