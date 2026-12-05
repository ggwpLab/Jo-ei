package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"golang.org/x/net/html"

	"github.com/ggwpLab/Jo-ei/internal/gate"
)

// FilterIndex dates individual distribution files, not their release version.
func (a *PyPIAdapter) FilterIndex(ctx context.Context, doc []byte, contentType, requestPath string, maxBytes int64, decide gate.ArtifactDecider) (gate.IndexRewrite, error) {
	kind, err := indexKind(contentType, requestPath)
	if err != nil {
		return gate.IndexRewrite{}, err
	}
	dates := make(map[string]time.Time)
	missing := false
	if kind == kindHTML {
		missing = pyPIHTMLHasFiles(doc, requestPath)
	}
	if kind != kindHTML {
		dates, missing, err = pyPIFileDates(doc)
		if err != nil {
			return gate.IndexRewrite{}, err
		}
	}
	parts := strings.Split(strings.Trim(requestPath, "/"), "/")
	if missing && len(parts) >= 2 && parts[1] != "" {
		for name, date := range a.projectFileDates(ctx, parts[1], maxBytes) {
			if prior, ok := dates[name]; !ok || date.After(prior) {
				dates[name] = date
			}
		}
	}
	return a.rewriteIndex(doc, contentType, requestPath, dates, decide)
}

func pyPIHTMLHasFiles(doc []byte, requestPath string) bool {
	rw := linkRewriter{base: &url.URL{Scheme: "http", Host: proxyHost, Path: requestPath}}
	z := html.NewTokenizer(bytes.NewReader(doc))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return false
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		token := z.Token()
		if token.Data != "a" {
			continue
		}
		for _, attr := range token.Attr {
			if attr.Key != "href" {
				continue
			}
			if _, safe := rw.resolve(attr.Val); !safe {
				continue
			}
			u, err := url.Parse(normalizeLink(attr.Val))
			if err != nil {
				continue
			}
			if _, _, ok := parsePyPIFilename(path.Base(u.Path)); ok {
				return true
			}
		}
	}
}

func (a *PyPIAdapter) projectFileDates(ctx context.Context, project string, maxBytes int64) map[string]time.Time {
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	for _, base := range a.upstreams {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/pypi/"+url.PathEscape(project)+"/json", nil)
		if err != nil {
			continue
		}
		resp, err := a.httpClient.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			continue
		}
		doc, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		resp.Body.Close()
		if readErr != nil || int64(len(doc)) > maxBytes {
			continue
		}
		dates, _, parseErr := pyPIFileDates(doc)
		if parseErr == nil {
			return dates
		}
	}
	return nil
}

// Missing/invalid dates stay unknown; the artifact gate must still check them.
func pyPIFileDates(doc []byte) (map[string]time.Time, bool, error) {
	var top struct {
		Files    []map[string]json.RawMessage            `json:"files"`
		URLs     []map[string]json.RawMessage            `json:"urls"`
		Releases map[string][]map[string]json.RawMessage `json:"releases"`
	}
	if err := json.Unmarshal(doc, &top); err != nil {
		return nil, false, fmt.Errorf("decoding PyPI file dates: %w", err)
	}
	files := append(top.Files, top.URLs...)
	for _, release := range top.Releases {
		files = append(files, release...)
	}
	dates := make(map[string]time.Time)
	missing := false
	for _, file := range files {
		var link string
		if err := json.Unmarshal(file["url"], &link); err != nil {
			continue
		}
		u, err := url.Parse(normalizeLink(link))
		if err != nil {
			continue
		}
		filename := path.Base(u.Path)
		if _, _, ok := parsePyPIFilename(filename); !ok {
			continue
		}
		var stamp string
		_ = json.Unmarshal(file["upload-time"], &stamp)
		if stamp == "" {
			_ = json.Unmarshal(file["upload_time_iso_8601"], &stamp)
		}
		date, err := parsePyPIUploadTime(stamp)
		if err != nil {
			missing = true
			continue
		}
		if prior, ok := dates[filename]; !ok || date.After(prior) {
			dates[filename] = date
		}
	}
	return dates, missing, nil
}
