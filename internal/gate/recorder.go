package gate

import (
	"net/http"
	"time"
)

// Verdict values recorded for an intercepted request.
const (
	VerdictPass     = "PASS"
	VerdictCache    = "CACHE"
	VerdictBlock    = "BLOCK"
	VerdictError    = "ERROR"
	VerdictScanning = "SCANNING" // live progress only
)

// Gate identifiers. For BLOCK events: the gate that blocked. For ERROR
// events: the stage that failed. For PASS events: the deepest gate the
// artifact cleared.
const (
	GateCache     = "cache"
	GateSupply    = "supply"
	GateCVE       = "cve"
	GateMalware   = "malware"
	GateImageScan = "image_scan"
)

// Event is one telemetry record per intercepted request outcome. Field
// semantics mirror the console's request objects (web/console).
type Event struct {
	RequestID  string
	Time       time.Time // outcome timestamp (request arrival = Time - LatencyMS)
	Ecosystem  string
	Package    string
	Version    string
	Verdict    string // PASS | CACHE | BLOCK | ERROR | SCANNING
	Gate       string // cache | supply | cve | malware
	LatencyMS  int64
	HTTPStatus int
	Reason     string
	Source     string   // "metadata" for preliminary holds; empty means artifact
	BlockedBy  []string // "supply_chain" | "cve" | "malware" | "denylist"

	// RequestedVersion retains the exact Docker digest when Version shows its tag.
	RequestedVersion string `json:",omitempty"`

	// CVE block details.
	CVEs []CVEFinding

	// Malware block details.
	MalwareEngine    string
	MalwareSignature string

	// Supply-chain details (also set on PASS when metadata was fetched).
	PublishedAt time.Time
	BlockUntil  time.Time // non-zero only for supply-chain blocks
}

// Recordable excludes expected upstream absence and throttling from telemetry.
// These outcomes still belong in diagnostic logs and HTTP metrics.
func (ev Event) Recordable() bool {
	return ev.Verdict != VerdictError || (ev.HTTPStatus != http.StatusNotFound && ev.HTTPStatus != http.StatusTooManyRequests)
}

// ReasonDenylisted is the block reason produced by the policy engine for
// denylisted packages; telemetry counts it separately from CVE blocks.
const ReasonDenylisted = "denylisted"

// ReasonScanIncomplete is the block reason (and blocked_by value) when the
// malware engine could not scan an artifact in full: blocked, because it was
// not fully checked, but not reported as malware.
const ReasonScanIncomplete = "scan_incomplete"

// Recorder receives telemetry events. Implementations must be safe for
// concurrent use and must never block or fail the proxy data path: Record
// returns nothing. telemetry.Hub satisfies it structurally.
// Observation buffers may drop and count incoming events when full or closed;
// losing an observation must never change checks or authorize an artifact.
type Recorder interface {
	Record(Event)
}
