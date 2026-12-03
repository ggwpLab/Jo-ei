# Proxy Refinements Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Deliver the eight approved proxy, metadata, CVSS, and public package-lookup refinements.

**Architecture:** Keep outcome logging separate from recorded observations, and give accepted artifact work a service-owned lifetime. Share immutable policy snapshots and a bounded ready-response cache across npm/PyPI metadata processing. Serve exact recorded-result lookup through a standalone public page and a dedicated read-only endpoint.

**Tech Stack:** Go 1.26.11, SQLite, existing React/esbuild assets, Node 22 behavior tests, Docker, and one CVSS calculation dependency if needed.

**Spec:** [Approved design](../specs/2026-12-03-proxy-refinements-design.md).

## Global Constraints

- The lookup page displays the **last known result**, without starting scans or downloads.
- It is a **standalone public page, separate from the console**, accessible without authentication. Its lookup data endpoint is public as well.
- HTTP 404 remains unrecorded in the database; it does not become a stored outcome for this page.
- The metadata cache stores **ready filtered responses** and is invalidated when policy changes.
- Cache defaults: 60-second TTL and a shared 256 MiB budget for retained bodies and headers, including retained identity/gzip forms.
- Quarantine remains temporary age holds; preserve denylist, allowlist, off, dry_run, and all-rejected semantics.
- Preserve existing size limits, upstream idle timeouts, scanner timeouts, transport limits, shutdown budget, and asynchronous telemetry admission.
- Preserve existing severity classification and policy thresholds. Distinguish an unavailable CVSS score from an actual 0.0.
- Run all Go checks, including benchmarks, in Docker using the toolchain from go.mod and existing joei-gomod/joei-gocache volumes.
- Generate bundles with `go generate ./web`; never edit generated JavaScript by hand. Keep comments/docs and this plan in English.
- Store environment/measurement artifacts outside the repository in Codex memory. Do not start unrelated backlog work.

## Review Focus

- A policy update during metadata construction must not publish the old body or emit obsolete holds as the new policy's result (Task 6).
- A new wheel on an old PyPI release must keep its own upload date; a missing/failed supplemental date lookup must not authorize its download (Tasks 4–5).
- Client disconnect followed by shutdown must not outlive scanner/cache dependencies or publish a partial artifact (Task 3).
- Identical coordinates with an earlier event followed by an unrecorded 404 must still show that dated earlier event, while a database error must not become No data (Task 8).
- A public page must not bootstrap console authentication, expose privileged fields, or enable out-of-order browser responses to replace the user's latest lookup (Task 8).

## Delivery order and verification setup

Tasks 1–3 are independent correctness changes. Tasks 4–6 form the metadata
delivery group and share explicit interfaces. Task 7 supplies CVSS semantics
used by Task 8. Task 9 validates the complete branch. These are independently
reviewable deliverables in one plan because they implement one approved spec;
no cross-task parallel edits are required.

Commands below run from the repository root. Docker bind source `.` is the
checkout; the named module/build volumes are reused. Establish baseline unit,
integration, build, and current JS results with Task 9's commands before product
edits; report pre-existing failures separately. Verify working-tree isolation
with the worktree skill before execution and preserve the existing feature
branch and its approved documents. Use channel handshakes rather than sleeps
for cancellation/concurrency tests. Each task follows red → green and commits
only its own files after verification.

### Task 1: Keep HTTP 404/429 out of recorded ERROR outcomes

**Files:** Modify `internal/gate/recorder.go`, `internal/proxy/handler.go`,
`internal/proxy/download.go`, `internal/proxy/dockerproxy/handler.go`;
test `internal/gate/recorder_test.go` (new), `internal/proxy/recorder_test.go`,
`internal/proxy/logging_test.go`, `internal/proxy/throttle_test.go`,
`internal/proxy/dockerproxy/handler_test.go`.

**Interfaces:** Add `func (ev Event) Recordable() bool` in gate. It returns false
only for ERROR with HTTPStatus 404 or 429. Existing Recorder remains unchanged.

- [x] **Write regressions:** `TestEventRecordable` uses
  `[]struct{ verdict string; status int; want bool }{{"ERROR",404,false},{"ERROR",429,false},{"ERROR",502,true},{"ERROR",503,true},{"BLOCK",403,true}}`.
  Handler tests assert `rec.Code == status`, `len(recorder.events) == 0` for
  excluded outcomes, preserved Retry-After/logs, and one event for 502/503.
  Include metadata upstreams that all return 404 and mixed not-found/throttle.
- [x] **Verify red:**
  `docker run --rm --mount type=bind,source=.,target=/src -v joei-gomod:/go/pkg/mod -v joei-gocache:/root/.cache/go-build -w /src -e GOTOOLCHAIN=local golang:1.26.11 go test ./internal/gate ./internal/proxy ./internal/proxy/dockerproxy -race`.
  Expect new assertions to fail against existing behavior.
- [x] **Implement:** Always call logx.Outcome; call Recorder only when
  `ev.Recordable()`. Use upstream.Attempts.AllNotFound before classifying a
  metadata failure as 502. Do not filter old database rows or add a new verdict.
- [x] **Verify green:** Repeat the focused command; require PASS, correct HTTP
  statuses/logs, and unchanged recorded 502/503 behavior.
- [x] **Commit:** `fix: keep upstream not-found and throttle outcomes in logs`.

### Task 2: Render ERROR at the failed gate

**Files:** Modify `web/console/src/hero.jsx`,
`web/console/behavior.test.cjs`, generated `web/console/app.bundle.js`.

**Interfaces:** Keep buildFlow/useGateFlow; include the original verdict in
each flow item so ERROR uses red rejection visuals with error-specific text.
Use ERROR.gate for its stop index. Preserve BLOCK's existing blocked_by mapping.

- [x] **Write regressions:** Export buildFlow for the existing VM test harness.
  For each known gate assert `flow.block === gateIndex` for ERROR; assert no
  unsuccessful token becomes purified, including unknown-gate/image_scan
  fallback. Assert the error label differs from a policy rejection. Preserve
  PASS/CACHE and BLOCK examples and all three treatment class selections.
- [x] **Verify red:** Generate through Docker with Task 1's Docker prefix and
  `go generate ./web`, then run `node --test web/console/behavior.test.cjs`;
  expect the new ERROR assertions to fail.
- [x] **Implement:** Stop ERROR at its gate, map an unknown failed stage to a
  conservative visible stop, retain the verdict for labeling, and reuse existing
  red states in Procession/Lanterns/Ink Scroll. Do not merge error/block counters.
- [x] **Verify green:** Regenerate and repeat JS tests; require PASS and inspect
  all three treatments with an ERROR example.
- [x] **Commit:** `fix: stop pipeline error animation at the failed gate`.

### Task 3: Finish artifact work after client cancellation

**Files:** Create `internal/proxy/work.go`, `internal/proxy/work_test.go`,
`internal/proxy/disconnect_test.go`; modify `internal/proxy/handler.go`,
`internal/proxy/download.go`, `cmd/jo-ei/main.go`, `cmd/jo-ei/routes.go`,
`cmd/jo-ei/shutdown_test.go`; add `integration/client_disconnect_test.go`.

**Interfaces:** Add `NewWorkGroup() *WorkGroup`,
`(*WorkGroup).Start(context.Context) (context.Context, func(), bool)`, and
`(*WorkGroup).Shutdown(context.Context) error` in proxy. Start preserves values,
detaches client cancellation, and registers a completion callback. Shutdown
stops admissions, drains until its supplied deadline, cancels remaining work,
and joins it. Add `HandlerConfig.Work *WorkGroup` and matching sharedDeps field;
NewHandler supplies a private group when none is injected.

- [x] **Write regressions:** With a real httptest connection, wait for the
  upstream body-read or scanner-start signal and disconnect the client. Assert
  `cache.Get(ref)` eventually finds a full checked artifact, the next request
  has `X-Joei-Cache: HIT`, and upstream/scanner counters do not repeat.
  Assert blocked, interrupted, oversized, and scanner-failed files are absent
  and temporary files are removed. Check preserved request_id, transport idle
  timeout, and resource limits. A shutdown test asserts worker cancellation and
  worker completion happen before fake scanner/cache Close, using one deadline.
- [x] **Verify red:**
  `docker run --rm --mount type=bind,source=.,target=/src -v joei-gomod:/go/pkg/mod -v joei-gocache:/root/.cache/go-build -w /src -e GOTOOLCHAIN=local golang:1.26.11 go test ./internal/proxy ./cmd/jo-ei -race`.
  Expect cancellation/cache assertions to fail.
- [x] **Implement:** Acquire a work lease for accepted artifact processing;
  use its context for metadata/CVE/download/AV and defer release. Finish cache
  publication even after disconnect; skip client response writes once the
  client is gone, while logging/recording the work outcome. Drain the shared
  group before writer shutdown and dependency close, using group.Begin's budget.
  Avoid changing transparent traffic, Docker lifecycle, or artifact admission.
- [x] **Verify green:** Repeat focused tests and run Task 9's integration
  command with `-run ClientDisconnect`; require PASS, including forced shutdown.
- [x] **Commit:** `fix: complete checked artifact caching after disconnect`.

### Task 4: Share metadata policy decisions and record age holds

**Files:** Modify `internal/gate/gate.go`, `internal/gate/recorder.go`,
`internal/policy/runtime.go`, `internal/proxy/metadata.go`,
`internal/console/events.go`, `web/console/src/api.js`; create
`internal/proxy/metadata_policy.go`, `internal/proxy/metadata_policy_test.go`;
extend `internal/proxy/metadata_test.go`, `internal/policy/runtime_persist_test.go`,
`internal/telemetry/sqlite_test.go`, `internal/console/server_test.go`.

**Interfaces:** Add `type ArtifactDecider func(*PackageRef, time.Time) bool`
and `type MetadataPolicy interface { MetadataSnapshot() (PolicyDecider, SCFilter, uint64) }`
to gate. Runtime implements MetadataSnapshot, returning immutable engine/filter
from the same snapshot with its revision; increment revision only on successful
installation. Add optional `Event.Source string` (legacy empty means artifact).
In proxy add `newMetadataDecisions(ctx context.Context, policy gate.PolicyDecider,
filter gate.SCFilter) *metadataDecisions`, methods
`Decide(*gate.PackageRef, time.Time) bool`, `ExpiresAt() time.Time`, and
`Events(time.Time) []gate.Event`. The collector aggregates age holds by
ecosystem/name/version, retaining the latest per-version BlockUntil. Compute
the earliest overall transition from individual file deadlines before that
aggregation, so a file that matures earlier can reappear while another file
of its version is still held. Events are constructed after filtering succeeds.

- [x] **Write regressions:** Metadata tests assert young-version events have
  `Verdict == "BLOCK"`, `Gate == "supply"`, `Source == "metadata"`, correct dates,
  and unique request ids. Assert one per version, maximum file deadline,
  all-rejected holds, and no holds for allowlist, denylist, off, dry_run, or a
  malformed document. Commit telemetry before checking Quarantine. Runtime
  tests assert a failed persistent update leaves revision/decisions unchanged.
- [x] **Verify red:**
  `docker run --rm --mount type=bind,source=.,target=/src -v joei-gomod:/go/pkg/mod -v joei-gocache:/root/.cache/go-build -w /src -e GOTOOLCHAIN=local golang:1.26.11 go test ./internal/proxy ./internal/policy ./internal/telemetry ./internal/console -race`.
- [x] **Implement:** Adapt existing npm VersionDecider to the collector without
  changing the npm adapter's public interface. Evaluate only denylist and
  age rules; a missing date never implies a clean scan. Pass source through
  committed event JSON and console normalization. Emit holds through the
  existing nonblocking Recorder after a successful response build. Task 6 moves
  emission inside the coalesced, revision-checked ready-response build.
- [x] **Verify green:** Repeat focused tests and console behavior tests after
  regeneration; require PASS and no changes to telemetry admission guarantees.
- [x] **Commit:** `feat: record metadata age holds with policy snapshots`.

### Task 5: Filter PyPI indexes per artifact file

**Files:** Modify `internal/gate/gate.go`, `internal/proxy/index.go`,
`internal/proxy/adapters/pypi_index.go`; create
`internal/proxy/adapters/pypi_filter.go`,
`internal/proxy/adapters/pypi_filter_test.go`; extend
`internal/proxy/index_test.go`, `internal/proxy/adapters/pypi_index_test.go`;
create `integration/pypi_metadata_filter_test.go`.

**Interfaces:** Add optional `gate.IndexFilterer` with
`FilterIndex(ctx context.Context, doc []byte, contentType, requestPath string,
maxBytes int64, decide ArtifactDecider) (IndexRewrite, error)`.
PyPI implements it; preserve IndexRewriter compatibility. maxBytes bounds
the supplemental decoded project document, using the existing effective index
cap (64 MiB by default). Task 4's collector supplies the file decider.

- [x] **Write regressions:** For HTML, Simple JSON, and legacy JSON, pair an old
  sdist with a new wheel of the same version and another allowed release.
  Assert the old file survives, the new file is hidden, the recorded deadline
  matches the wheel, and all surviving links stay on the proxy. Assert one
  logical supplemental project lookup across many versions, including fallback
  between configured mirrors. Test missing/invalid dates and failed/oversized
  supplemental lookup: no date is invented and direct download still runs its
  normal gates. Cover root listing, duplicate attributes, unsafe URLs, gzip,
  malformed/oversized main documents, all-rejected, and all policy modes.
- [x] **Verify red:**
  `docker run --rm --mount type=bind,source=.,target=/src -v joei-gomod:/go/pkg/mod -v joei-gocache:/root/.cache/go-build -w /src -e GOTOOLCHAIN=local golang:1.26.11 go test ./internal/proxy/adapters ./internal/proxy -race`.
- [x] **Implement:** Extend the existing safe rewriter with per-file decisions;
  reuse filename parsing/normalization and date parsing. Resolve safe artifact
  links before applying policy. Read native dates first, supplement missing
  dates once per project, and preserve HTML/JSON representation and unknown
  fields. On all-rejected, retain only safely rewritten routable links, while
  keeping collected age holds. Avoid per-version network calls.
- [x] **Verify green:** Repeat focused tests and Task 9's integration command
  with `-run PyPI`; require PASS with no link-rewriting regressions.
- [x] **Commit:** `feat: filter young PyPI files from package metadata`.

### Task 6: Cache ready npm/PyPI metadata safely

**Files:** Create `internal/proxy/metadata_cache.go`,
`internal/proxy/metadata_cache_test.go`; modify `internal/proxy/handler.go`,
`internal/proxy/metadata.go`, `internal/proxy/index.go`,
`internal/proxy/metadata_policy.go`, `cmd/jo-ei/main.go`,
`cmd/jo-ei/routes.go`; extend related metadata/index/runtime tests.

**Interfaces:** Add `NewMetadataCache(maxBytes int64, ttl time.Duration) *MetadataCache`
and fields `HandlerConfig.MetadataCache *MetadataCache` and
`HandlerConfig.MetadataPolicy gate.MetadataPolicy`, propagated through
sharedDeps. Construct one process-wide instance with `256<<20, 60*time.Second`.
Use private immutable metadataResponse entries containing status, cloned
headers, identity/gzip bodies, synthetic ETag, and expiry. MetadataCache owns
mutex-protected byte accounting/LRU and a singleflight.Group. Builders use an
independent Task 3 work lease. If no snapshot provider is supplied, use the
existing uncached path instead of caching an unversioned mutable policy.

- [x] **Write regressions:** Count upstream, parser/decider, and gzip calls:
  warm GET and conditional GET add zero calls, while policy/TTL/BlockUntil
  changes force a rebuild. A barrier-controlled update during construction
  asserts no old body or old hold is published. Assert one build/hold set for
  concurrent identical callers and that leader disconnect does not cancel it.
  Test credential, host/link base, route prefix, URI/query, Accept, registry,
  and encoding isolation; multi-valued credential headers; Vary/no-store;
  upstream Age/max-age/Expires/no-cache/private/Set-Cookie; 204/error/non-GET; byte-budget eviction
  including gzip; oversized bypass; expired entries; synthetic ETag/304 and
  `private, no-cache` on all successful/304 metadata paths. Client revalidation
  must not suppress policy changes.
- [x] **Verify red:**
  `docker run --rm --mount type=bind,source=.,target=/src -v joei-gomod:/go/pkg/mod -v joei-gocache:/root/.cache/go-build -w /src -e GOTOOLCHAIN=local golang:1.26.11 go test ./internal/proxy ./internal/policy ./cmd/jo-ei -race`.
- [x] **Implement:** Key the full request/representation/credential/base/registry
  identity plus snapshot revision. Coalesce fetch, filter, serialization, gzip,
  ETag, and hold emission together. Recheck revision before publication; discard
  obsolete work and rebuild using one immutable snapshot. Expire at the minimum
  freshness/TTL/age transition, evict LRU by retained bytes, and never cache an
  unsupported Vary or forbidden upstream response. Bypass caching for private
  and Set-Cookie responses; unshareable flight results require an independent
  uncached fetch for each caller rather than sharing per-caller cookies.
  Do not leak per-caller headers through shared responses. Share existing safe read and
  response helpers instead of adding a parallel HTTP proxy stack.
- [x] **Verify green:** Repeat focused tests and full metadata integration
  tests; require PASS. Measure cold/warm npm/PyPI CPU, allocations, and latency
  using a Docker-only harness and fixtures kept in Codex memory; preserve raw
  results outside the checkout and report measured limits without invented gains.
- [x] **Commit:** `feat: cache filtered metadata with policy and age invalidation`.

### Task 7: Carry real CVSS scores from sources to UI

**Files:** Modify `internal/gate/gate.go`, `internal/scanner/osv.go`,
`internal/proxy/dockerproxy/trivy.go`, `internal/console/events.go`,
`web/console/src/api.js`, `web/console/src/drawer.jsx`,
`go.mod`, `go.sum`; create `internal/scanner/cvss.go`,
`internal/scanner/cvss_test.go`; extend OSV/Trivy/telemetry/console and JS tests.

**Interfaces:** Preserve CVEFinding.Score float64 and add ScoreKnown bool.
Add `func (f CVEFinding) CVSS() *float64`: valid known scores, including zero,
produce a number; absent/invalid scores produce nil. Preserve legacy positive
scores even when ScoreKnown is absent. Console/public JSON uses nullable cvss.
In scanner, `osvScore(entries []osvSeverity) (float64, bool)` calculates the
maximum valid base score; use a documented library with CVSS v2/v3.x/v4 support,
verified against primary documentation before pinning its version.

- [x] **Write regressions:** Known vector fixtures assert exact published base
  scores for v2, v3.0/3.1, and v4.0. Test multiple assessments, malformed vectors,
  numeric bounds, actual 0.0, missing scores, and legacy positive-score JSON.
  Match package-specific OSV severities only to the queried package. Trivy
  vendor assessments choose the highest valid score. Assert source → persisted
  event → console JSON → rendered score, with unchanged severity/threshold.
  JS assertions require `"CVSS unavailable"` for null and `"0.0"` for known zero.
- [x] **Verify red:**
  `docker run --rm --mount type=bind,source=.,target=/src -v joei-gomod:/go/pkg/mod -v joei-gocache:/root/.cache/go-build -w /src -e GOTOOLCHAIN=local golang:1.26.11 go test ./internal/gate ./internal/scanner ./internal/proxy/dockerproxy ./internal/telemetry ./internal/console -race`.
- [x] **Implement:** Parse OSV severity assessments and Trivy CVSS numeric
  assessments, preserving the existing severity policy. Carry score presence
  through JSON and JS normalization; remove the drawer's missing-score fallback
  to 0. Do not fetch or backfill scores for old records.
- [x] **Verify green:** Repeat focused tests and regenerated console behavior
  tests; require PASS, including real zero versus unavailable.
- [x] **Commit:** `fix: preserve source CVSS scores and missing-score state`.

### Task 8: Deliver standalone anonymous package lookup

**Files:** Modify `internal/telemetry/repo.go`, `internal/telemetry/sqlite.go`,
`internal/telemetry/store.go`, `cmd/jo-ei/console.go`, `web/web.go`,
`internal/uibuild/main.go`, `web/console/src/drawer.jsx`,
`web/console/behavior.test.cjs`, generated `web/console/app.bundle.js`,
`.github/workflows/ci.yml`;
create `internal/lookup/handler.go`, `internal/lookup/handler_test.go`,
`web/shared/package-details.jsx`, `web/lookup/index.html`,
`web/lookup/src/app.jsx`, `web/lookup/styles.css`,
generated `web/lookup/app.bundle.js`, `web/lookup/behavior.test.cjs`,
`cmd/jo-ei/lookup_test.go`; extend telemetry and embedded-web tests.

**Interfaces:** Add `Latest(ctx context.Context, ref gate.PackageRef)
(gate.Event, bool, error)` to telemetry.Repo, sqliteRepo, and Store. Unlike
existing soft-failing feed reads, preserve errors for the public lookup.
Add `lookup.NewHandler(store interface { Latest(context.Context, gate.PackageRef)
(gate.Event, bool, error) }, logger zerolog.Logger) http.Handler` and
`web.LookupHandler() http.Handler`. Mount public `GET /lookup/api/result` and
page/assets at `/lookup/` outside sessions.Middleware; leave `/api/` protected.
Endpoint accepts ecosystem/name/version and returns `{found:true,result:...}`
or `{found:false}` with HTTP 200; invalid inputs return 400, read failure returns
503 with a generic lookup_unavailable code. Use an explicit allowlisted response
DTO with Task 7's nullable CVSS and Task 4's source. No raw gate.Event dump.

- [x] **Write regressions:** Exact lookup differentiates similar names, versions,
  ecosystems, and SQL/LIKE metacharacters; equal timestamps select higher id.
  Test PyPI normalization, yarn→npm, and existing case-sensitive ecosystem
  conventions. Assert missing record returns found:false; an unrecorded 404
  does not add a row or overwrite an earlier observation. Read failure returns
  503, not found:false. Real-root tests request page/API without credentials
  and with locked console sessions; `/api/requests` remains protected.
  Assert no settings, credentials, cache paths, raw SQL errors, or policy-edit
  controls in public output. JS tests cover all verdicts, absent details,
  timestamp/source/age/CVSS, accessible form/error/loading states, escaped
  package content, and overlapping lookups where the latest input wins.
  Fail any public-page fetch to `/api/auth/*`, `/api/policy`, or `/api/events`.
- [x] **Verify red:**
  `docker run --rm --mount type=bind,source=.,target=/src -v joei-gomod:/go/pkg/mod -v joei-gocache:/root/.cache/go-build -w /src -e GOTOOLCHAIN=local golang:1.26.11 go test ./internal/telemetry ./internal/lookup ./cmd/jo-ei ./web -race`.
  Run `node --test web/console/behavior.test.cjs web/lookup/behavior.test.cjs`
  after generation once the failing public-page fixtures can load.
- [x] **Implement:** Add the parameterized exact query and a forward-only
  composite index `(ecosystem, package, version, ts DESC, id DESC)`. Normalize
  only according to existing adapters, require known ecosystem and nonempty
  name/version, and preserve read errors. Build a separately embedded React
  entry point with no console api.js/app.jsx bootstrap. Extract only reusable
  presentation from the drawer into `PackageDetails({ event, cveThreshold })`;
  the optional threshold is supplied by the console only. Depend on React and
  explicit props, with no global JOEI/policy/auth dependency. Preserve the
  existing selected-event CVE regression when updating the JSX test harness
  to render extracted components. Share existing visual primitives/assets
  where useful. Label No data without asserting a definite upstream 404;
  show errors/blocks and dated allowed observations with accurate explanations.
  Cancel/ignore stale browser requests. Add both bundles and both behavior
  suites to existing generation/CI checks.
- [x] **Verify green:** Repeat focused Go/JS commands and inspect anonymous
  `/lookup/` for BLOCK, ERROR, PASS/CACHE, No data, read failure, and narrow
  layout. Verify request tracing shows no authenticated console dependencies.
- [x] **Commit:** `feat: add public standalone package result lookup`.

### Task 9: Validate and prepare the complete change for review

**Files:** Update this plan's checkboxes, approved spec implementation status,
relevant user-facing documentation (`README.md` and `CHANGELOG.md` as needed),
and Codex memory/roadmap. Product changes remain limited to Tasks 1–8.

**Interfaces:** No new product interfaces. Preserve the existing feature branch
and produce a reviewable PR into main after the chosen review workflow.

- [x] **Run unit/race validation:**
  `docker run --rm --mount type=bind,source=.,target=/src -v joei-gomod:/go/pkg/mod -v joei-gocache:/root/.cache/go-build -w /src -e GOTOOLCHAIN=local golang:1.26.11 go test ./... -race`.
  Require PASS for every package.
- [x] **Run integration/race validation:**
  `docker run --rm --mount type=bind,source=.,target=/src -v joei-gomod:/go/pkg/mod -v joei-gocache:/root/.cache/go-build -w /src -e GOTOOLCHAIN=local golang:1.26.11 go test -tags integration ./integration/... -race`.
  Require PASS, including metadata quarantine and disconnect/cache scenarios.
- [x] **Build and verify generated assets:** Use the same Docker invocation
  for `go build ./...` and `go generate ./web`. Run both Node behavior suites,
  check generated bundles are reproducible, `git diff --check`, gofmt on changed
  Go files, project release-notes checks, and golangci-lint v2.12.2 as in CI.
  Require zero failures and no uncommitted generation drift.
- [x] **Review the branch:** Follow the selected execution workflow's review
  requirement. Check cache revision races, shutdown/dependency order, public
  exposure, score presence, and the complete spec checklist. Fix material
  findings and rerun checks justified by those fixes. Document actual measured
  metadata performance and any remaining limits; do not broaden unrelated work.
- [x] **Finish:** Commit required docs/status updates, record validation and
  task status in independent Codex memory, and prepare the PR with concrete
  behavior and validation evidence. Do not mark the stage complete until all
  eight refinements and required checks are finished.

## Plan self-review

The eight required behavior sections map respectively to Tasks 1, 2, 3, 5,
4–6, 6, 7, and 8. All five Review Focus cases have explicit owning-task tests.
Task 4 defines the snapshot/decision/source contracts before Tasks 5–6 use
them; Task 3 defines the work lifetime before metadata coalescing uses it;
Task 7 defines nullable score semantics before public presentation uses it.
Task 8 keeps both public routes outside console auth while testing that auth
still protects console APIs. No additional product feature is included.

## Owner follow-up: configuration and readability

Keep the existing PR and its behavior. Add `cache.metadata.ttl_seconds` and
`cache.metadata.max_size_mb`, defaulting to 60 seconds and 256 MiB. YAML and
environment overrides follow the existing loader. Zero disables response
retention; negative or overflowing values fail validation. Disabled retention
still uses immutable policy snapshots and coordinated quarantine publication.

- [x] Reproduce missing config support and disabled-cache snapshot regressions;
  wire the settings, document defaults/units/zero behavior, and verify in Docker.
- [x] Simplify metadata response construction and remove the test-only decider
  wrapper, preserving policy, HTTP, cancellation and credential behavior.
- [x] Run unit/integration race suites, build, lint and JS behavior checks;
  review the focused diff and update the existing PR and Codex memory.
