// Package diffmask masks known-dynamic regions out of response bodies
// (timestamps, nonces, request IDs, ad slots, etc.) before hashing, and
// diffs response signatures against a baseline while ignoring headers that
// were observed to be noisy under clean, repeated sampling.
package diffmask

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"sort"
	"time"

	"cacheforge/internal/types"
)

// defaultNoisePatterns match common sources of harmless response variance.
// Each match is replaced with a stable placeholder so two otherwise-identical
// bodies hash the same even if a timestamp or request-id differs.
var defaultNoisePatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z?\b`),                               // ISO8601
	regexp.MustCompile(`\b[A-Za-z]{3}, \d{2} [A-Za-z]{3} \d{4} \d{2}:\d{2}:\d{2} GMT\b`),                  // HTTP-date
	regexp.MustCompile(`\b\d{10,13}\b`),                                                                   // unix epoch (s or ms)
	regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`), // UUID
	regexp.MustCompile(`(?i)(csrf[-_]?token|nonce|request[-_]?id|x-trace-id)["':= ]+[A-Za-z0-9_\-\.]{8,}`),
}

const placeholder = "\x00MASKED\x00"

// Masker holds the compiled noise patterns (defaults plus any pattern-pack
// supplied extras) used to normalize bodies before hashing.
type Masker struct {
	patterns []*regexp.Regexp
}

// New builds a Masker from the default patterns plus optional extra regexes
// (e.g. a site-specific ad-slot id format supplied in a pattern pack).
func New(extra []string) (*Masker, error) {
	m := &Masker{patterns: append([]*regexp.Regexp{}, defaultNoisePatterns...)}
	for _, p := range extra {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, err
		}
		m.patterns = append(m.patterns, re)
	}
	return m, nil
}

// Mask replaces all noisy substrings with a stable placeholder.
func (m *Masker) Mask(body []byte) []byte {
	out := body
	for _, re := range m.patterns {
		out = re.ReplaceAll(out, []byte(placeholder))
	}
	return out
}

// Hash returns the sha256 hex digest of the masked body.
func (m *Masker) Hash(body []byte) string {
	masked := m.Mask(body)
	sum := sha256.Sum256(masked)
	return hex.EncodeToString(sum[:])
}

// headersOfInterest are the only headers the differ looks at beyond the
// cache/vary signal itself — kept small and explicit so new noise sources
// don't silently creep into the diff surface.
var headersOfInterest = []string{
	"vary", "content-type", "content-encoding", "etag", "x-cache", "cf-cache-status",
	"x-cache-status", "x-varnish", "age", "cache-control", "location",
}

// CacheStatusHeaders is the ordered list of headers checked, in priority
// order, to classify a response as a cache HIT/MISS/etc. Different
// CDNs/proxies name this differently (Varnish: X-Varnish/Age, Fastly/
// Cloudflare: CF-Cache-Status, generic: X-Cache).
var CacheStatusHeaders = []string{"cf-cache-status", "x-cache-status", "x-cache", "x-varnish"}

// BuildSignature extracts a ResponseSignature from a live *http.Response.
// The caller is responsible for having already read and closed the body;
// bodyBytes is passed separately so this function has no I/O side effects.
func BuildSignature(resp *http.Response, bodyBytes []byte, masker *Masker, latencyNanos int64) types.ResponseSignature {
	hdrs := map[string]string{}
	for _, h := range headersOfInterest {
		if v := resp.Header.Get(h); v != "" {
			hdrs[h] = v
		}
	}
	cacheStatus := ""
	for _, h := range CacheStatusHeaders {
		if v := resp.Header.Get(h); v != "" {
			cacheStatus = v
			break
		}
	}
	sig := types.ResponseSignature{
		StatusCode:    resp.StatusCode,
		ContentLength: int64(len(bodyBytes)),
		BodyHash:      masker.Hash(bodyBytes),
		Headers:       hdrs,
		CacheStatus:   cacheStatus,
		Vary:          resp.Header.Get("Vary"),
		Latency:       time.Duration(latencyNanos),
	}
	return sig
}

// Compare diffs a mutated response signature against the baseline,
// ignoring any header in noisyHeaders (headers the jitter profiler observed
// to vary across clean, repeated baseline samples).
func Compare(baseline, mutated types.ResponseSignature, noisyHeaders map[string]bool) types.Delta {
	d := types.Delta{}
	d.StatusChanged = baseline.StatusCode != mutated.StatusCode
	d.ContentLengthChanged = baseline.ContentLength != mutated.ContentLength
	d.BodyHashChanged = baseline.BodyHash != mutated.BodyHash
	d.VaryChanged = baseline.Vary != mutated.Vary
	d.CacheStatusChanged = baseline.CacheStatus != mutated.CacheStatus

	changed := map[string]bool{}
	for k, v := range baseline.Headers {
		if noisyHeaders[k] {
			continue
		}
		if mutated.Headers[k] != v {
			changed[k] = true
		}
	}
	for k, v := range mutated.Headers {
		if noisyHeaders[k] {
			continue
		}
		if baseline.Headers[k] != v {
			changed[k] = true
		}
	}
	for k := range changed {
		d.ChangedHeaders = append(d.ChangedHeaders, k)
	}
	sort.Strings(d.ChangedHeaders)
	return d
}
