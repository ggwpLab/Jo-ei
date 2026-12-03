package proxy

import (
	"bytes"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/httpx"
	"github.com/ggwpLab/Jo-ei/internal/logx"
)

// MetadataCache retains ready responses, bounded across every registry.
type MetadataCache struct {
	mu              sync.Mutex
	maxBytes, bytes int64
	ttl             time.Duration
	lru             list.List
	items           map[string]*list.Element
	group           singleflight.Group
}

type metadataResponse struct {
	header     http.Header
	body, gzip []byte
	status     int
	expires    time.Time
}
type metadataEntry struct {
	key      string
	response *metadataResponse
	size     int64
}
type metadataBuild struct {
	upstream http.Header
	events   []gate.Event
	expires  time.Time
}
type metadataFlight struct {
	response            *metadataResponse
	owner               *http.Request
	shareable, obsolete bool
	events              []gate.Event
}

func NewMetadataCache(maxBytes int64, ttl time.Duration) *MetadataCache {
	return &MetadataCache{maxBytes: maxBytes, ttl: ttl, items: make(map[string]*list.Element)}
}

func (c *MetadataCache) get(key string) *metadataResponse {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.items[key]
	if e == nil {
		return nil
	}
	item := e.Value.(metadataEntry)
	if !time.Now().Before(item.response.expires) {
		c.remove(e)
		return nil
	}
	c.lru.MoveToFront(e)
	return item.response
}

func (c *MetadataCache) remove(e *list.Element) {
	item := e.Value.(metadataEntry)
	delete(c.items, item.key)
	c.bytes -= item.size
	c.lru.Remove(e)
}

func (c *MetadataCache) put(key string, response *metadataResponse) {
	size := int64(cap(response.body) + cap(response.gzip) + len(key) + 256)
	for k, values := range response.header {
		size += int64(len(k))
		for _, v := range values {
			size += int64(len(v) + 16)
		}
	}
	if size > c.maxBytes || !time.Now().Before(response.expires) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.items[key]; e != nil {
		c.remove(e)
	}
	for c.bytes+size > c.maxBytes {
		c.remove(c.lru.Back())
	}
	c.items[key] = c.lru.PushFront(metadataEntry{key, response, size})
	c.bytes += size
}

// Capture the existing cold path rather than duplicate its HTTP/parser rules.
type metadataCapture struct {
	header   http.Header
	body     bytes.Buffer
	status   int
	maxBytes int64
	overflow bool
}

func (w *metadataCapture) Header() http.Header { return w.header }
func (w *metadataCapture) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *metadataCapture) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	if w.status != http.StatusOK && int64(w.body.Len())+int64(len(p)) > w.maxBytes {
		w.overflow = true
		return 0, errors.New("non-document metadata response exceeds the size cap")
	}
	return w.body.Write(p)
}

func (h *Handler) serveMetadataCached(w http.ResponseWriter, r *http.Request, process func(*Handler, http.ResponseWriter, *http.Request)) {
	c := h.cfg.MetadataCache
	if c == nil || h.cfg.MetadataPolicy == nil || c.maxBytes <= 0 || c.ttl <= 0 || r.Method != http.MethodGet || (r.Body != nil && r.Body != http.NoBody) {
		process(h, w, r)
		return
	}
	refresh := r.Header.Get("Cache-Control") != "" || r.Header.Get("Pragma") != ""
	base, err := h.cfg.PublicBase.Base(r)
	if err != nil {
		writeJSONError(w, 400, "bad_forwarded_header")
		return
	}
	identity := fmt.Sprintf("%p\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s", h, strings.Join(h.cfg.Adapter.UpstreamURLs(r), "\x00"), r.URL.RequestURI(), strings.Join(r.Header.Values("Accept"), "\n"), credentialTag(r), base.String(), RoutePrefix(r.Context()))
	for {
		policy, filter, revision := h.cfg.MetadataPolicy.MetadataSnapshot()
		sum := sha256.Sum256([]byte(identity + "\x00" + strconv.FormatUint(revision, 10)))
		key := hex.EncodeToString(sum[:])
		build := func(cacheable bool) metadataFlight {
			result := h.buildMetadata(r, process, policy, filter, c.ttl)
			current := h.cfg.MetadataPolicy.PublishMetadata(revision, func() {
				if cacheable && result.shareable {
					c.put(key, result.response)
				}
				for _, ev := range result.events {
					if h.cfg.Recorder != nil {
						h.cfg.Recorder.Record(ev)
					}
				}
			})
			if !current {
				return metadataFlight{obsolete: true}
			}
			// Diagnostic sinks may block; keep them outside the policy lock.
			for _, ev := range result.events {
				h.logMetadataEvent(r.Context(), ev)
			}
			result.events = nil
			return result
		}
		var response *metadataResponse
		if !refresh {
			response = c.get(key)
		}
		if response == nil {
			var result metadataFlight
			if refresh {
				result = build(false)
			} else {
				v, _, _ := c.group.Do(key, func() (any, error) {
					if ready := c.get(key); ready != nil {
						return metadataFlight{response: ready, shareable: true}, nil
					}
					return build(true), nil
				})
				result = v.(metadataFlight)
				if !result.obsolete && !result.shareable && result.owner != r {
					result = build(false)
				}
			}
			if result.obsolete {
				continue
			}
			response = result.response
		}
		_, _, current := h.cfg.MetadataPolicy.MetadataSnapshot()
		if current != revision {
			continue
		}
		if response == nil {
			writeJSONError(w, 503, "service_stopping")
			return
		}
		response.write(w, r, h)
		return
	}
}

func (h *Handler) buildMetadata(r *http.Request, process func(*Handler, http.ResponseWriter, *http.Request), policy gate.PolicyDecider, filter gate.SCFilter, ttl time.Duration) metadataFlight {
	ctx, done, ok := h.cfg.Work.Start(r.Context())
	if !ok {
		return metadataFlight{owner: r}
	}
	defer done()
	started := time.Now()
	request := r.Clone(ctx)
	request.Header.Del("If-None-Match")
	request.Header.Del("If-Modified-Since")
	request.Header.Set("Accept-Encoding", "identity")
	cfg := h.cfg
	cfg.MetadataCache = nil
	cfg.Policy = policy
	cfg.Filter = filter
	worker := NewHandler(cfg)
	worker.metadataBuild = &metadataBuild{}
	maxMB := h.cfg.IndexMaxMB
	if maxMB <= 0 {
		maxMB = defaultIndexMaxMB
	}
	capture := &metadataCapture{header: make(http.Header), maxBytes: int64(maxMB) << 20}
	process(worker, capture, request)
	if capture.overflow {
		capture = &metadataCapture{header: make(http.Header), maxBytes: 1024}
		writeJSONError(capture, http.StatusBadGateway, "metadata_response_too_large")
	}
	response := &metadataResponse{header: capture.header, body: capture.body.Bytes(), status: capture.status}
	if response.status == 0 {
		response.status = http.StatusOK
	}
	response.expires = metadataExpiry(worker.metadataBuild.upstream, started, ttl)
	if limit := worker.metadataBuild.expires; !limit.IsZero() && limit.Before(response.expires) {
		response.expires = limit
	}
	shareable := response.status == http.StatusOK && !response.expires.IsZero()
	if shareable {
		response.gzip, _ = gzipBytes(response.body)
	}
	return metadataFlight{response: response, owner: r, shareable: shareable, events: worker.metadataBuild.events}
}

func (response *metadataResponse) write(w http.ResponseWriter, r *http.Request, h *Handler) {
	if r.Context().Err() != nil {
		return
	}
	copyProxyHeaders(w.Header(), response.header)
	if response.status == http.StatusOK && etagMatches(strings.Join(r.Header.Values("If-None-Match"), ", "), response.header.Get("ETag")) {
		w.Header().Del("Content-Length")
		w.Header().Del("Content-Encoding")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	payload := response.body
	if response.status == http.StatusOK && clientAcceptsGzip(r) {
		payload = response.gzip
		if payload == nil {
			payload, _ = gzipBytes(response.body)
		}
		if payload != nil {
			w.Header().Set("Content-Encoding", "gzip")
		} else {
			payload = response.body
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(response.status)
	if _, err := httpx.CopyWithWriteDeadline(w, bytes.NewReader(payload), httpx.DefaultWriteIdleTimeout); err != nil {
		log := logx.Logger(r.Context(), h.metaLog)
		event := log.Error()
		if r.Context().Err() != nil {
			event = log.Debug()
		}
		event.Err(err).Msg("writing cached metadata response")
	}
}

func metadataExpiry(header http.Header, started time.Time, ttl time.Duration) time.Time {
	if header == nil || len(header.Values("Set-Cookie")) > 0 {
		return time.Time{}
	}
	for _, line := range header.Values("Vary") {
		for _, name := range strings.Split(line, ",") {
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "", "accept", "accept-encoding", "authorization", "cookie":
			default:
				return time.Time{}
			}
		}
	}
	maxAge, sharedAge := int64(-1), int64(-1)
	for _, line := range header.Values("Cache-Control") {
		for _, raw := range strings.Split(line, ",") {
			key, value, _ := strings.Cut(strings.ToLower(strings.TrimSpace(raw)), "=")
			switch key {
			case "no-store", "no-cache", "private":
				return time.Time{}
			case "max-age", "s-maxage":
				n, err := strconv.ParseInt(strings.Trim(value, "\" "), 10, 32)
				if err != nil || n < 0 {
					return time.Time{}
				}
				if key == "s-maxage" {
					sharedAge = n
				} else {
					maxAge = n
				}
			}
		}
	}
	if sharedAge >= 0 {
		maxAge = sharedAge
	}
	now := time.Now()
	issued := started
	if date, err := http.ParseTime(header.Get("Date")); err == nil {
		issued = date
	}
	age := now.Sub(issued)
	if age < 0 {
		age = 0
	}
	if raw := header.Get("Age"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || n < 0 {
			return time.Time{}
		}
		if value := time.Duration(n) * time.Second; value > age {
			age = value
		}
	}
	expires := now.Add(ttl)
	if maxAge >= 0 {
		if limit := now.Add(time.Duration(maxAge)*time.Second - age); limit.Before(expires) {
			expires = limit
		}
	}
	if raw := header.Get("Expires"); raw != "" {
		date, err := http.ParseTime(raw)
		if err != nil {
			return time.Time{}
		}
		if limit := now.Add(date.Sub(issued) - age); limit.Before(expires) {
			expires = limit
		}
	}
	if !now.Before(expires) {
		return time.Time{}
	}
	return expires
}

func metadataClientHeaders(dst, upstream http.Header) {
	cc := "private, no-cache"
	if strings.Contains(strings.ToLower(upstream.Get("Cache-Control")), "no-store") {
		cc = "private, no-cache, no-store"
	}
	dst.Set("Cache-Control", cc)
	vary := []string{"Accept", "Accept-Encoding", "Authorization", "Cookie"}
	for _, line := range upstream.Values("Vary") {
		for _, name := range strings.Split(line, ",") {
			if name = strings.TrimSpace(name); name != "" {
				found := false
				for _, prior := range vary {
					if strings.EqualFold(prior, name) {
						found = true
					}
				}
				if !found {
					vary = append(vary, name)
				}
			}
		}
	}
	dst.Set("Vary", strings.Join(vary, ", "))
}
