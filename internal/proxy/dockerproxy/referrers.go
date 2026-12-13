package dockerproxy

import (
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// A referrers 404 prompts an OCI client to try a matching fallback tag.
// The tag alone is ambiguous. Keep short-lived, single-use hints for logging
// only. They never affect the upstream lookup, verdict or HTTP response.
type referrerProbes struct {
	mu    sync.Mutex
	until map[string]time.Time
}

var referrerDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func (p *referrerProbes) observe(method string, pp ParsedPath) bool {
	if method != http.MethodGet {
		return false
	}
	switch pp.Kind {
	case KindReferrers:
		if !referrerDigest.MatchString(pp.Reference) {
			return false
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.until == nil || len(p.until) >= 1024 {
			p.until = make(map[string]time.Time)
		}
		p.until[tagIndexKey(pp.Repo, strings.Replace(pp.Reference, ":", "-", 1))] = time.Now().Add(10 * time.Second)
	case KindManifest:
		if !strings.HasPrefix(pp.Reference, "sha256-") {
			return false
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		key := tagIndexKey(pp.Repo, pp.Reference)
		until := p.until[key]
		delete(p.until, key)
		return time.Now().Before(until)
	}
	return false
}
