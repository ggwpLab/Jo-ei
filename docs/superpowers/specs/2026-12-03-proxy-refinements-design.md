# Proxy, metadata, and UI refinements

Date: 2026-12-03. Status: implemented; independent review findings addressed and local validation complete.

## Intent and agreed decisions

Implement the owner's eight requested refinements: exclude HTTP 404/429 from
ERROR events, fix ERROR animation, finish checks after client disconnect,
filter young PyPI files, reflect metadata filtering in quarantine, cache
metadata, display real CVSS scores, and provide package-result lookup.

The owner selected:

- The lookup page displays the **last known result**, without starting scans
  or downloads.
- It is a **standalone public page, separate from the console**, accessible
  without authentication. Its lookup data endpoint is public as well.
- Its main use case is troubleshooting a failed build: a package manager
  reports that a package could not be downloaded, and the user looks up whether
  the last recorded outcome was an error or a policy block. If no record exists,
  the page displays **No data**. HTTP 404 remains unrecorded in the database;
  it does not become a stored outcome for this page.
- The metadata cache stores **ready filtered responses** and is invalidated
  when policy changes.

The concrete defaults and boundaries below were proposed by Codex and accepted
with the owner's design approval.
Keep the existing Go, SQLite, and React stack. Work takes place on a feature
branch and produces a PR into main, validated under the project's rules.

## Approaches

1. **Cache ready responses: selected by the owner.** Avoids repeated filtering,
   serialization, and gzip compression. Requires policy, proxy address,
   representation, credentials, and age-hold expiry to participate in cache
   correctness.
2. **Cache source documents.** Reduces upstream requests but retains filtering
   costs on every request. Not selected.

For package lookup, active checking and retrieval of recorded results were
considered. The owner selected retrieval: it answers quickly, but describes
an observation at its recorded time rather than guaranteeing current safety.
The page and its data endpoint are served independently of console sessions.

## Current behavior and scope

- `internal/proxy/handler.go` and `dockerproxy/handler.go` log an outcome and
  then pass it to Recorder, including HTTP 404/429.
- `web/console/src/hero.jsx:buildFlow` stops only BLOCK events. ERROR already
  carries the failed stage in its gate field.
- `internal/proxy/download.go` uses the HTTP request context for metadata,
  CVE checks, download, and AV. Request cancellation interrupts these steps
  before caching.
- PyPI's IndexRewriter rewrites HTML, Simple JSON, and legacy JSON API links
  without applying age policy. npm already uses VersionDecider.
- `internal/proxy/metadata.go` coalesces concurrent npm metadata fetches,
  but does not retain ready responses for later requests.
- Quarantine reads age-related BLOCK@supply events with a future BlockUntil
  from SQLite. Metadata filtering does not currently create these events.
- Neither OSV nor Trivy populates CVEFinding.Score; the drawer substitutes 0.0.
- Feed search matches substrings and cannot replace exact package lookup.
- `cmd/jo-ei/console.go` mounts the console at `/console/` and protects console
  data under `/api/` with session middleware. The public lookup needs its own
  routes outside that middleware and its own page entry point.

Changes reach these handlers, adapters, runtime policy, telemetry, public
lookup routes/page, console CVSS and animation components, and their checks.
Unrelated backlog items, S3/HA, and neighboring refactors are outside scope.

## Required behavior

### HTTP 404 and 429

Preserve the HTTP response, Retry-After, and diagnostic logs. Do not pass an
ERROR outcome whose final HTTP status is 404 or 429 to Recorder: it must not
reach SQLite, SSE, the feed, Recent activity, or verdict ERROR counters.
HTTP metrics still count the actual response. Apply the same rule to package
and Docker proxies. Keep other errors and existing historical records.

When every metadata upstream reports not found, preserve that classification
rather than turning it into an artificial HTTP 502 ERROR.

### Gate Pipeline

Stop ERROR at its recorded gate and display red feedback in all three
animation treatments. Its label describes a check error; BLOCK retains its
existing meaning. An unknown gate must not make an unsuccessful outcome
appear successful. Keep error and policy-block counters separate.

### Finish work after client disconnect

An accepted artifact request continues metadata retrieval, required checks,
download, and publication of an allowed result to cache independently of
client-context cancellation. Preserve request_id and other context values,
while giving the service control over the work's lifetime.

Retain existing size limits, upstream idle timeouts, scanner timeouts, and
transport limits. During shutdown, allow work to finish within the shared
shutdown budget; cancel it when the budget expires and join it before closing
its dependencies. Do not leave an independent background context detached
from service shutdown.

Cache only complete, allowed, checked files. Never publish partial, blocked,
or unchecked files. Remove temporary files on every outcome. Do not attempt
to resend a result to a disconnected client. The next request receives the
checked cached artifact. Fix the shared package-proxy path, using PyPI as the
main regression scenario; preserve Docker's existing work lifecycle.

### PyPI filtering

Apply existing denylist, min-age, supply allowlist, off, and dry_run behavior
to HTML Simple, JSON Simple, and the legacy JSON API. Preserve mandatory link
rewriting and rejection of documents that cannot be made safe.

Decide per file: a newly uploaded wheel for an old release must not inherit
an old sdist's age. Read dates from Simple JSON's `upload-time` or the JSON
API's `upload_time_iso_8601`. Supplement HTML and documents missing dates with
one size-bounded project metadata fetch and match individual files; do not
perform a network request per version. If a date remains unavailable, do not
assume the file is old: skip its preliminary age filter and keep the full
check mandatory at download time. Denylist still applies without a date.

When policy rejects all routable files, follow npm's existing principle:
retain safely rewritten links so an artifact request receives a meaningful
block. Never retain links that bypass the proxy. Project-list pages without
artifact files need only link rewriting.

### Quarantine during metadata filtering

An age rejection found in npm/PyPI metadata produces BLOCK@supply with
PublishedAt, BlockUntil, a reason, and source `metadata`. This represents a
preliminary block, without downloading or AV-scanning the artifact. For
multiple files in one version, retain the latest BlockUntil; the existing
quarantine view continues grouping by ecosystem/name/version.

Record each rejected version once while building the cache result; cache hits
do not emit duplicate events. Give events unique request_id values so versions
from one metadata document do not collide in the UI. Include age rejections
from the all-rejected fallback. Holds become visible after normal asynchronous
telemetry commit. Observation loss on a full buffer never changes admission.

Agreed boundary: quarantine remains a list of temporary age holds. Denylist
retains its permanent block without an invented release deadline. Do not
create new age holds in off or dry_run mode.

### Ready metadata cache

Use one memory-bounded in-process cache for npm/PyPI. Defaults:
60-second TTL and a shared 256 MiB budget for retained bodies and headers.
These are defaults for `cache.metadata.ttl_seconds` and
`cache.metadata.max_size_mb`, configurable through YAML or environment variables
at startup. Either zero disables retention while preserving policy snapshots,
filtering and quarantine publication; negative or overflowing values are invalid.
The cache starts empty after restart. Evict least recently used entries;
serve an oversized entry through the ordinary path without retaining it.
Do not add a separate persistent cache of source documents.

The key includes registry/upstream configuration, full URI including query,
Accept, an Authorization/Cookie fingerprint, rewritten-link base address, and
policy revision. Never store credentials in cleartext keys or logs. Support
identity and gzip, accounting for both retained representations in the budget.
Respect upstream Vary and caching restrictions; do not retain errors,
no-store responses, or responses with unsupported variation. Cache GET only.

Coalesce ready-response construction for identical keys. A cache hit must not
invoke the parser, filter, gzip, or upstream. Synthetic ETag and HTTP 304 use
the selected current entry.

An entry expires at the earliest of its TTL, remaining upstream freshness,
and the nearest BlockUntil that changes visible files. Every successful
runtime-policy update changes the revision. An old response or old in-flight
operation cannot fill the new revision's cache. If policy changes during
construction, rebuild against the current policy.

Require client revalidation with `private, no-cache` so browser/shared caches
do not hide policy changes. Supply appropriate Vary for representations,
including on HTTP 304 responses.

### CVSS

Populate Score at the source adapters: OSV severity vectors/scores and numeric
CVSS assessments in Trivy reports. Support standard CVSS v2, v3.x, and v4.
Use an existing library for vector calculation, adding a dependency if needed;
do not implement the scoring standard just for display.

For multiple assessments, deterministically select the highest available
valid base score. Distinguish an unavailable score from an actual 0.0; show
"CVSS unavailable" when absent. Do not fetch scores for historical events over
the network. Preserve existing severity classification and policy thresholds.

### Standalone public package-result page

Provide a separate page, for example `/lookup/`, with a form for ecosystem,
package name, and exact version/tag/digest. It is not a console screen and
requires no login, console session, or admin/operator role. Its page entry
point must work without bootstrapping console authentication or calling
protected console APIs.

The user arrives after a failed build or download, enters the package
coordinates reported by the package manager, and receives the last recorded
result with an understandable explanation of the failure.

Mount a dedicated public, read-only GET endpoint alongside the page, for
example `/lookup/api/result`, outside console session middleware. Query
SQLite with exact, parameterized ecosystem/name/version matching, not feed
substring search. Order equal timestamps by event id and honor each
ecosystem's existing name normalization. Both the page and its endpoint work
without credentials, including when console sessions are locked.

Render a card resembling feed details:

- PASS/CACHE: allowed in the last recorded observation.
- BLOCK: blocked, with the recorded reason and relevant policy/CVE/malware
  details explaining why the package could not be downloaded.
- ERROR: the recorded processing/check error, rather than a claim that the
  package is malicious or clean.
- No matching record: **No data**. Explain that no result is recorded for these
  coordinates. An unrecorded HTTP 404 leads to this state when no earlier
  retained record exists; do not infer or display a definite 404 from missing
  data. If an earlier record exists, show that dated observation.

Show the observation time, gate, source, CVE/CVSS, malware information, and
age-hold details when present. Distinguish a storage/read failure from No data.
Reuse presentation code/styles from the feed drawer where practical, while
keeping a separate page entry point. The public page has no policy-editing,
allowlist, or denylist controls. Return only package-diagnostic fields;
console settings, credentials, internal file paths, and raw database errors
are not part of the public response. Existing console APIs remain protected.

The card explicitly describes the last observation, including preliminary
metadata blocks. It must not imply that every wheel/classifier was checked,
that disabled scanners ran, or that an old policy is current. The lookup
starts no network checks or downloads and changes no policy or recorded
outcome. Existing telemetry retention and asynchronous visibility still apply.
HTTP 404 is not persisted to support this page.

## Verification and acceptance

1. HTTP 404/429 regressions: preserve HTTP status, Retry-After, and logs;
   do not call Recorder for package/Docker outcomes; retain HTTP 502/503 ERROR.
2. JS checks: ERROR turns red and stops at its gate; preserve BLOCK/PASS/CACHE
   behavior across animation treatments.
3. Real HTTP disconnects during download and scanning: work finishes and the
   next request uses checked cache. Also cover blocks, partial upstream data,
   size limits, timeouts, and shutdown.
4. PyPI HTML/JSON: old and young files, new wheels of old releases,
   allowlist/denylist/off/dry_run, unknown dates, all-rejected, gzip,
   malformed/oversized documents, and safe links.
5. npm/PyPI holds appear in quarantine after commit; cover multiple files,
   cache hits, expiry, and unique events.
6. Cache: repeated requests invoke no filter/upstream/gzip; credential,
   address, Accept, URI, and registry isolation; ETag/304; policy/time
   invalidation; policy-update races; TTL, budget, eviction, and upstream
   restrictions. Compare cold/warm paths on representative npm/PyPI documents
   for CPU, allocations, and latency; promise no numerical gain before measuring.
7. CVSS: known vectors/numeric scores, multiple assessments, absent/invalid
   scores, actual 0.0, and scanner → SQLite → API → card propagation.
8. Public lookup: anonymous access to the page and its GET endpoint through
   the real root handler, including locked console sessions; exact matching,
   normalization, equal timestamps, every verdict, No data, read failures,
   and cards with/without details. An unrecorded 404 yields No data without
   inserting an event. Verify that console APIs remain protected and public
   responses expose only package-diagnostic fields.

Run all Go checks, including benchmarks, in Docker using the toolchain from
go.mod and existing joei-gomod/joei-gocache volumes. Final validation includes
full unit and integration suites with -race, build, golangci-lint, JS behavior
tests, and regenerated app.bundle.js plus any new public-page bundle.
Store environment/measurement artifacts outside the repository in Codex memory.

## Format references

- [Simple repository API](https://packaging.python.org/en/latest/specifications/simple-repository-api/)
  defines optional per-file upload-time.
- [PyPI JSON API](https://docs.pypi.org/api/json/)
  provides upload_time_iso_8601 and release file lists.
- [OSV schema](https://ossf.github.io/osv-schema/)
  defines severity vectors, including CVSS_V4.

## Left to the implementer

Exact helper names, public route names, the CVSS library after compatibility
checks, function boundaries, test placement, and visual details within the
existing design system. A step-by-step plan follows design approval. This
document records the approved scope; implementation evidence is summarized below.

## Implementation evidence

All eight refinements are implemented. The final independent branch review found
six material issues; each was reproduced and fixed in one regression-test pass:
artifact denylist enforcement without OSV/on cache hits, isolated forced metadata
refresh, atomic hold publication versus policy updates, cancellation of real AV
sockets, bounded non-document metadata capture, and Docker digest lookup aliases.
Metadata publication is serialized with policy updates; diagnostic log writes and
HTTP response writes remain outside the policy lock. Existing Docker observations
without a requested digest are preserved and cannot gain that missing alias.

Validation: full Go unit/race and integration/race suites, build, golangci-lint
2.12.2, reproducible web generation, 12 JavaScript behavior tests, release-note
checks, and desktop/mobile public-page checks. The browser check covers verdicts,
CVSS, metadata holds, No data, injected read failure, and absence of console API
requests. Environment-specific logs and screenshots are kept outside the repo.

A synthetic 1000-version/file gzip microbenchmark measured npm cold responses at
14.60–15.14 ms versus warm 12.63–16.07 us; PyPI cold at 19.39–20.03 ms versus warm
5.71–6.35 us. CPU and allocations also fell on the warm path. These figures describe
this in-process workload, not production installation performance.
