// Package lookup serves public read-only diagnostics for exact package coordinates.
package lookup

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/rs/zerolog"

	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/logx"
	"github.com/ggwpLab/Jo-ei/internal/proxy/adapters"
)

type resultStore interface {
	Latest(context.Context, gate.PackageRef) (gate.Event, bool, error)
}

var pyPISeparators = regexp.MustCompile(`[._-]+`)

func NewHandler(store resultStore, logger zerolog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			write(w, 405, map[string]string{"error": "method_not_allowed"})
			return
		}
		ref, ok := coordinates(r)
		if !ok {
			write(w, 400, map[string]string{"error": "invalid_coordinates"})
			return
		}
		ev, found, err := store.Latest(r.Context(), ref)
		if err != nil {
			log := logx.Logger(r.Context(), logger)
			log.Error().Err(err).Msg("reading public package result")
			write(w, 503, map[string]string{"error": "lookup_unavailable"})
			return
		}
		if !found {
			write(w, 200, map[string]bool{"found": false})
			return
		}
		write(w, 200, struct {
			Found  bool       `json:"found"`
			Result resultJSON `json:"result"`
		}{true, toResult(ev)})
	})
}

func coordinates(r *http.Request) (gate.PackageRef, bool) {
	query := r.URL.Query()
	ref := gate.PackageRef{Ecosystem: strings.ToLower(strings.TrimSpace(query.Get("ecosystem"))), Name: strings.TrimSpace(query.Get("name")), Version: strings.TrimSpace(query.Get("version"))}
	if len(ref.Ecosystem) > 16 || len(ref.Name) == 0 || len(ref.Name) > 1024 || len(ref.Version) == 0 || len(ref.Version) > 512 || strings.ContainsFunc(ref.Name+ref.Version, unicode.IsControl) {
		return ref, false
	}
	switch ref.Ecosystem {
	case "pypi":
		ref.Name = pyPISeparators.ReplaceAllString(strings.ToLower(ref.Name), "-")
	case "yarn":
		ref.Ecosystem = "npm"
	case "go":
		if strings.Contains(ref.Name+ref.Version, "!") {
			req := &http.Request{URL: &url.URL{Path: "/" + ref.Name + "/@v/" + ref.Version + ".zip"}}
			parsed, ok := adapters.NewGoAdapter(nil).NormalizeRequest(req)
			if !ok {
				return ref, false
			}
			ref = *parsed
		}
	case "npm", "maven", "rubygems", "docker":
	default:
		return ref, false
	}
	return ref, true
}

// The public response deliberately contains only package-diagnostic fields.
type resultJSON struct {
	RequestID    string       `json:"request_id"`
	TS           time.Time    `json:"ts"`
	Eco          string       `json:"eco"`
	Pkg          string       `json:"pkg"`
	Ver          string       `json:"ver"`
	RequestedVer string       `json:"requested_ver,omitempty"`
	Verdict      string       `json:"verdict"`
	Gate         string       `json:"gate"`
	HTTP         int          `json:"http"`
	Lat          int64        `json:"lat"`
	Reason       string       `json:"reason,omitempty"`
	Source       string       `json:"source"`
	CVEs         []cveJSON    `json:"cves,omitempty"`
	Malware      *malwareJSON `json:"malware,omitempty"`
	Supply       *supplyJSON  `json:"supply,omitempty"`
}
type cveJSON struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"`
	Summary  string   `json:"summary"`
	CVSS     *float64 `json:"cvss"`
}
type malwareJSON struct {
	Engine    string `json:"engine"`
	Signature string `json:"signature"`
}
type supplyJSON struct {
	PublishedAt time.Time  `json:"published_at"`
	BlockUntil  *time.Time `json:"block_until,omitempty"`
}

func toResult(ev gate.Event) resultJSON {
	result := resultJSON{RequestID: ev.RequestID, TS: ev.Time, Eco: ev.Ecosystem, Pkg: ev.Package, Ver: ev.Version, Verdict: ev.Verdict, Gate: ev.Gate, HTTP: ev.HTTPStatus, Lat: ev.LatencyMS, Reason: ev.Reason, Source: ev.Source}
	result.RequestedVer = ev.RequestedVersion
	if result.Source == "" {
		result.Source = "artifact"
	}
	for _, cve := range ev.CVEs {
		result.CVEs = append(result.CVEs, cveJSON{cve.ID, cve.Severity.String(), cve.Summary, cve.CVSS()})
	}
	if ev.MalwareEngine != "" || ev.MalwareSignature != "" {
		result.Malware = &malwareJSON{ev.MalwareEngine, ev.MalwareSignature}
	}
	if !ev.PublishedAt.IsZero() {
		result.Supply = &supplyJSON{PublishedAt: ev.PublishedAt}
		if !ev.BlockUntil.IsZero() {
			result.Supply.BlockUntil = &ev.BlockUntil
		}
	}
	return result
}

func write(w http.ResponseWriter, status int, body any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
