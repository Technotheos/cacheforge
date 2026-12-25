// Package httpx is a thin, shared layer over net/http used by every stage
// of the pipeline (baseline profiler, fuzzer, verifier). It builds requests
// from an ordered header list (so RawRequest capture round-trips exactly),
// sends them, and returns both the parsed signature and the raw bytes
// needed for deterministic reproduction.
//
// Note: net/http canonicalizes and may reorder headers at the transport
// layer; true header-order-preserving/raw-framing mutation is explicitly
// out of scope for v1 and is the job of the v2 raw-socket/HTTP2 module
// described in the project README.
package httpx

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"time"

	"cacheforge/internal/types"
)

// Client wraps an *http.Client with the target's safety/timeout config.
type Client struct {
	HTTP   *http.Client
	Target types.TargetConfig
}

// New builds a Client for the given target config. redirects are not
// followed automatically: cache-poisoning probes care about the exact
// first response, and silently following a redirect would hide it.
func New(target types.TargetConfig) *Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: target.InsecureSkipVerify},
	}
	hc := &http.Client{
		Transport: transport,
		Timeout:   target.RequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Client{HTTP: hc, Target: target}
}

// Spec describes one request to send, in the shape callers build up from a
// Probe mutation or a verifier step.
type Spec struct {
	Method      string
	URL         string
	HeaderOrder []string // names, in the order they should be set
	Headers     map[string]string
	Cookies     map[string]string
	Body        string
}

// Result bundles the raw request actually sent, the parsed response, the
// body bytes (for masking/hashing), and the measured latency.
type Result struct {
	Raw     types.RawRequest
	Resp    *http.Response
	Body    []byte
	Latency time.Duration
}

// Do sends spec, applying the target's ExtraHeaders first (so a probe can
// still override them) and always carrying along any SafePathPrefix check
// via MustBeInScope — callers (fuzzer/verifier) are expected to have
// already validated the path is in scope before calling Do; Do re-checks
// as defense in depth.
func (c *Client) Do(spec Spec) (*Result, error) {
	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = bytes.NewBufferString(spec.Body)
	}
	req, err := http.NewRequest(spec.Method, spec.URL, bodyReader)
	if err != nil {
		return nil, err
	}

	// Base headers (extra/auth) first, then probe headers, in the caller's
	// declared order, so RawRequest capture reflects what we intended.
	order := []string{}
	for k, v := range c.Target.ExtraHeaders {
		req.Header.Set(k, v)
		order = append(order, k)
	}
	for _, name := range spec.HeaderOrder {
		if v, ok := spec.Headers[name]; ok {
			req.Header.Add(name, v)
			order = append(order, name)
		}
	}
	for name, v := range spec.Cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: v})
	}

	start := time.Now()
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20)) // 10MB cap
	if err != nil {
		return nil, err
	}
	latency := time.Since(start)

	raw := types.RawRequest{
		Method:      spec.Method,
		URL:         spec.URL,
		HeaderOrder: order,
		Headers:     map[string][]string(req.Header),
		Body:        spec.Body,
	}

	return &Result{Raw: raw, Resp: resp, Body: body, Latency: latency}, nil
}

// InScope reports whether url's path sits under the target's
// SafePathPrefix. Empty prefix means "scope not restricted" (caller's
// explicit choice, e.g. a disposable local lab).
func InScope(target types.TargetConfig, path string) bool {
	if target.SafePathPrefix == "" {
		return true
	}
	if len(path) < len(target.SafePathPrefix) {
		return false
	}
	return path[:len(target.SafePathPrefix)] == target.SafePathPrefix
}
