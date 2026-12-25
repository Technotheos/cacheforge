// Package types holds the shared data model used across CacheForge's
// pipeline: target configuration, probe definitions (loaded from YAML/JSON
// pattern packs), response signatures, and the results produced by the
// fuzzer and the poisoning verifier.
package types

import "time"

// TargetConfig describes the system under test: a cache/CDN/proxy sitting
// in front of an origin, plus the safety rails that keep testing scoped.
type TargetConfig struct {
	// BaseURL is the URL of the cache/CDN layer (what users actually hit).
	BaseURL string `json:"base_url" yaml:"base_url"`
	// OriginURL, if set, lets the verifier compare cache vs. origin directly
	// (e.g. hitting the backend on a different port/host bypassing the CDN).
	OriginURL string `json:"origin_url,omitempty" yaml:"origin_url,omitempty"`
	// SafePathPrefix restricts ALL mutation/poisoning traffic to paths under
	// this prefix. This is a hard safety rail: CacheForge refuses to send
	// canary/poisoning probes to any path outside it.
	SafePathPrefix string `json:"safe_path_prefix" yaml:"safe_path_prefix"`
	// ExtraHeaders are sent on every request (e.g. auth for a staging env).
	ExtraHeaders map[string]string `json:"extra_headers,omitempty" yaml:"extra_headers,omitempty"`
	// RequestTimeout bounds every single HTTP round trip.
	RequestTimeout time.Duration `json:"request_timeout" yaml:"request_timeout"`
	// Concurrency is the fuzzer worker pool size.
	Concurrency int `json:"concurrency" yaml:"concurrency"`
	// InsecureSkipVerify disables TLS verification (local lab only).
	InsecureSkipVerify bool `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
}

// Kind enumerates the slot a probe mutates.
type Kind string

const (
	KindHeader Kind = "header"
	KindQuery  Kind = "query"
	KindPath   Kind = "path"
	KindMethod Kind = "method"
	KindCookie Kind = "cookie"
)

// Category classifies the real-world bug class a probe targets, matching
// the pattern pack taxonomy (unkeyed headers, param cloaking, path
// normalization, Vary mismatches, HAR-derived dimensions).
type Category string

const (
	CategoryUnkeyedHeader Category = "unkeyed-header"
	CategoryParamCloak    Category = "param-cloak"
	CategoryPathNorm      Category = "path-normalization"
	CategoryVaryMismatch  Category = "vary-mismatch"
	CategoryHARDerived    Category = "har-derived"
	CategoryMethodQuirk   Category = "method-quirk"
)

// Probe is one typed edge case loaded from a pattern pack. The fuzzer
// mutates exactly one slot per probe (single-slot, feedback-guided — never
// combinatorial blind brute force).
type Probe struct {
	Name        string   `json:"name" yaml:"name"`
	Category    Category `json:"category" yaml:"category"`
	Kind        Kind     `json:"kind" yaml:"kind"`
	Slot        string   `json:"slot" yaml:"slot"` // header name / query param name / cookie name; ignored for path,method
	Values      []string `json:"values" yaml:"values"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	// Unkeyed is the pattern author's hypothesis that this slot is NOT part
	// of the cache key upstream — i.e. exactly the kind of thing that causes
	// poisoning when the origin's response varies on it anyway.
	Unkeyed bool `json:"unkeyed" yaml:"unkeyed"`
	// CanaryCapable marks probes whose Values support a {{canary}} template
	// token, which the verifier substitutes with a unique per-run token.
	CanaryCapable bool `json:"canary_capable,omitempty" yaml:"canary_capable,omitempty"`
}

// PatternPack is the top-level YAML/JSON document shape.
type PatternPack struct {
	Name    string  `json:"name" yaml:"name"`
	Version string  `json:"version" yaml:"version"`
	Probes  []Probe `json:"probes" yaml:"probes"`
}

// ResponseSignature is the masked, diffable fingerprint of an HTTP response.
type ResponseSignature struct {
	StatusCode    int               `json:"status_code"`
	ContentLength int64             `json:"content_length"`
	BodyHash      string            `json:"body_hash"` // sha256 of masked body
	Headers       map[string]string `json:"headers"`   // lower-cased name -> value (first)
	CacheStatus   string            `json:"cache_status,omitempty"`
	Vary          string            `json:"vary,omitempty"`
	Latency       time.Duration     `json:"latency"`
}

// Baseline is the output of the jitter profiler: a reference signature plus
// the set of headers/body regions known to be noisy (and therefore masked
// out of all future diffs) under clean, repeated requests.
type Baseline struct {
	Reference    ResponseSignature `json:"reference"`
	NoisyHeaders map[string]bool   `json:"noisy_headers"` // headers observed to vary across clean samples
	Samples      int               `json:"samples"`
	BuiltAt      time.Time         `json:"built_at"`
}

// Delta describes what changed between a baseline and a mutated response.
type Delta struct {
	StatusChanged        bool     `json:"status_changed"`
	ContentLengthChanged bool     `json:"content_length_changed"`
	BodyHashChanged      bool     `json:"body_hash_changed"`
	VaryChanged          bool     `json:"vary_changed"`
	CacheStatusChanged   bool     `json:"cache_status_changed"`
	ChangedHeaders       []string `json:"changed_headers,omitempty"`
}

// Any reports whether the delta represents a real, non-noise state change.
func (d Delta) Any() bool {
	return d.StatusChanged || d.ContentLengthChanged || d.BodyHashChanged ||
		d.VaryChanged || d.CacheStatusChanged || len(d.ChangedHeaders) > 0
}

// ProbeResult is what the feedback-guided fuzzer records for one probe/value
// trial.
type ProbeResult struct {
	Probe       Probe             `json:"probe"`
	Value       string            `json:"value"`
	Request     RawRequest        `json:"request"`
	Response    ResponseSignature `json:"response"`
	Delta       Delta             `json:"delta"`
	Interesting bool              `json:"interesting"`
	Expanded    bool              `json:"expanded"` // true if this value was tried because an earlier value in the same probe was interesting
}

// RawRequest captures exactly what was sent, in order, so findings are
// deterministically replayable.
type RawRequest struct {
	Method      string              `json:"method"`
	URL         string              `json:"url"`
	HeaderOrder []string            `json:"header_order"`
	Headers     map[string][]string `json:"headers"`
	Body        string              `json:"body,omitempty"`
}

// VerifyStep is one of the four steps of the poisoning verifier.
type VerifyStep struct {
	Name     string            `json:"name"`
	Request  RawRequest        `json:"request"`
	Response ResponseSignature `json:"response"`
	Passed   bool              `json:"passed"`
	Note     string            `json:"note,omitempty"`
}

// Finding is a confirmed (or refuted) cache-poisoning case, with the full
// 4-step evidence trail attached.
type Finding struct {
	Probe       Probe        `json:"probe"`
	Value       string       `json:"value"`
	CanaryToken string       `json:"canary_token"`
	CacheKeyURL string       `json:"cache_key_url"`
	Steps       []VerifyStep `json:"steps"`
	Confirmed   bool         `json:"confirmed"`
	Severity    string       `json:"severity"` // "confirmed-poisoning", "suspected", "false-positive"
	Summary     string       `json:"summary"`
	Timestamp   time.Time    `json:"timestamp"`
}
