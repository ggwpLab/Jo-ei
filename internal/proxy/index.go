package proxy

import (
	"net/http"
	"strings"

	"github.com/rs/zerolog"

	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/httpx"
	"github.com/ggwpLab/Jo-ei/internal/logx"
	"github.com/ggwpLab/Jo-ei/internal/upstream"
)

// defaultIndexMaxMB caps a decoded index document when HandlerConfig.IndexMaxMB
// is unset. The largest PyPI project pages are well under 10 MB.
const defaultIndexMaxMB = 64

// maxLoggedDrops bounds how many dropped links one warning lists.
const maxLoggedDrops = 5

// proxyIndex serves an index document only with its download links pointed at
// the proxy. An untouched index sends the client around the proxy entirely, so
// every path that cannot rewrite fails the request instead, as proxyMetadata
// does for npm.
func (h *Handler) proxyIndex(w http.ResponseWriter, r *http.Request, rw gate.IndexRewriter) {
	log := logx.Logger(r.Context(), h.metaLog).With().Str("path", r.URL.Path).Logger()

	// The client's validators belong to whatever copy it cached, which may be
	// upstream's unrewritten page (fetched directly, or through another
	// proxy). Upstream must never answer 304 for that copy, so the fetch is
	// always unconditional.
	// gzip is the only coding readMetadataDocument decodes, so ask for exactly
	// that rather than relaying the client's own Accept-Encoding.
	outbound := r.Clone(r.Context())
	outbound.Header.Del("If-None-Match")
	outbound.Header.Del("If-Modified-Since")
	outbound.Header.Set("Accept-Encoding", "gzip")
	// A partial response is a slice of a document that cannot be rewritten.
	outbound.Header.Del("Range")
	outbound.Header.Del("If-Range")

	resp, atts, err := h.forwardUpstream(outbound)
	if resp == nil {
		h.writeForwardError(w, atts, err, log)
		return
	}
	defer resp.Body.Close()
	if h.metadataBuild != nil {
		h.metadataBuild.upstream = resp.Header.Clone()
	}

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode < 300 && resp.StatusCode != http.StatusNoContent {
			// Another 2xx (203, 206, ...) may carry document bytes this path
			// does not rewrite.
			h.failIndex(w, log.Error().Int("status", resp.StatusCode), "unexpected upstream index status")
			return
		}
		// No document to rewrite (a redirect, 204, ...): relay as-is.
		copyProxyHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		if _, err := httpx.CopyWithWriteDeadline(w, resp.Body, httpx.DefaultWriteIdleTimeout); err != nil {
			log.Debug().Err(err).Msg("relaying index response")
		}
		return
	}

	maxMB := h.cfg.IndexMaxMB
	if maxMB <= 0 {
		maxMB = defaultIndexMaxMB
	}
	doc, rest, unsupported, err := readMetadataDocument(resp, int64(maxMB)<<20)
	switch {
	case err != nil:
		h.failIndex(w, log.Error().Err(err), "reading upstream index")
		return
	case unsupported:
		h.failIndex(w, log.Error().Str("content_encoding", resp.Header.Get("Content-Encoding")),
			"upstream index in an encoding the proxy cannot decode")
		return
	case rest != nil:
		h.failIndex(w, log.Error().Int("max_mb", maxMB), "upstream index exceeds the size cap")
		return
	}

	decisions := newMetadataDecisions(r.Context(), h.cfg.Policy, h.cfg.Filter)
	var out gate.IndexRewrite
	if filterer, ok := rw.(gate.IndexFilterer); ok {
		out, err = filterer.FilterIndex(r.Context(), doc, resp.Header.Get("Content-Type"), r.URL.Path, int64(maxMB)<<20, decisions.Decide)
	} else {
		out, err = rw.RewriteIndex(doc, resp.Header.Get("Content-Type"), r.URL.Path)
	}
	if err != nil {
		h.failIndex(w, log.Error().Err(err), "unparseable upstream index")
		return
	}
	h.recordMetadataHolds(r.Context(), decisions)
	if len(out.Dropped) > 0 {
		examples := out.Dropped
		if len(examples) > maxLoggedDrops {
			examples = examples[:maxLoggedDrops]
		}
		sanitized := make([]string, len(examples))
		for i, u := range examples {
			sanitized[i] = upstream.SanitizeURL(u)
		}
		log.Warn().Int("count", len(out.Dropped)).Strs("examples", sanitized).
			Msg("dropped index links that cannot route through the proxy")
	}
	log.Debug().Int("rewritten", out.Rewritten).Msg("index rewritten")

	tag := syntheticETag(out.Body)
	if etagMatches(strings.Join(r.Header.Values("If-None-Match"), ", "), tag) {
		w.Header().Set("ETag", tag)
		metadataClientHeaders(w.Header(), resp.Header)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeMetadataDocument(w, r, resp.Header, resp.StatusCode, out.Body, tag, log)
}

// failIndex logs why an index could not be rewritten and answers 502: serving
// it untouched would hand the client links around the proxy.
func (h *Handler) failIndex(w http.ResponseWriter, event *zerolog.Event, msg string) {
	event.Msg(msg)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = w.Write([]byte(`{"error":"index_rewrite_failed"}`))
}
