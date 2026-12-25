// Package verifier implements the 4-step poisoning confirmation sequence.
// A fuzzer "interesting" result is only ever a *hypothesis*. This package
// turns a hypothesis into a confirmed finding (or refutes it) using a
// unique, scoped canary token — never a shared/guessable payload — so a
// confirmed finding can only mean "this cache really did serve attacker-
// influenced content to a clean client," not an artifact of connection
// reuse, test ordering, or coincidence.
//
// Steps:
//  1. Baseline      — fresh cache-busted GET, clean, records reference body.
//  2. Canary inject — one request against the *shared* cache-key URL (no
//     buster) carrying the probe's mutated/unkeyed input with a unique
//     canary token substituted in. This is the only "write" to the cache.
//  3. Clean replay  — a brand-new request to the exact same cache-key URL,
//     deliberately omitting the probe's mutation, simulating a normal
//     client. If the canary token shows up in this response, the cache
//     served attacker-influenced content to a client that never sent the
//     payload: that's poisoning.
//  4. Expiry check  — after the declared TTL (or an explicit purge/bust),
//     confirm the canary is gone from a fresh clean replay. This both
//     eliminates false positives (e.g. the "hit" in step 3 was actually a
//     coincidence/sticky-session artifact that never clears) and bounds
//     the blast radius of the test itself.
package verifier

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	"cacheforge/internal/diffmask"
	"cacheforge/internal/httpx"
	"cacheforge/internal/types"
)

// Verifier runs the 4-step sequence for a single probe/value pair.
type Verifier struct {
	Client  *httpx.Client
	Masker  *diffmask.Masker
	TTLWait time.Duration // how long to wait before the expiry check
}

// New constructs a Verifier. ttlWait should be set to (slightly more than)
// the cache's configured TTL for the path under test. If 0, the expiry
// step still runs but a warning is attached to the finding noting that
// expiry wasn't meaningfully exercised.
func New(client *httpx.Client, masker *diffmask.Masker, ttlWait time.Duration) *Verifier {
	return &Verifier{Client: client, Masker: masker, TTLWait: ttlWait}
}

// stepResult bundles a VerifyStep with the raw bytes of its response body,
// since the Finding's exported VerifyStep intentionally doesn't carry the
// full body (reproducers get that from re-sending RawRequest).
type stepResult struct {
	step *types.VerifyStep
	body []byte
}

// Verify runs all four steps for one candidate finding and returns the
// completed Finding with full evidence attached, regardless of outcome —
// callers should always export it (via the report package) for audit
// purposes, even when Confirmed is false.
func (v *Verifier) Verify(path string, probe types.Probe, value string) (*types.Finding, error) {
	if !probe.CanaryCapable {
		return nil, fmt.Errorf("probe %q is not canary-capable; cannot safely verify poisoning (no {{canary}} slot)", probe.Name)
	}
	if !httpx.InScope(v.Client.Target, path) {
		return nil, fmt.Errorf("path %q is outside safe_path_prefix — refusing to verify", path)
	}

	canary, err := newCanary()
	if err != nil {
		return nil, err
	}

	finding := &types.Finding{
		Probe:       probe,
		Value:       value,
		CanaryToken: canary,
		Timestamp:   time.Now().UTC(),
	}

	bustedURL, cacheKeyURL, err := v.urls(path)
	if err != nil {
		return nil, err
	}
	finding.CacheKeyURL = cacheKeyURL

	// --- Step 1: baseline (cache-busted, clean) -----------------------------
	s1, err := v.send("baseline", httpx.Spec{Method: "GET", URL: bustedURL})
	if err != nil {
		return nil, fmt.Errorf("step 1 (baseline) failed: %w", err)
	}
	s1.step.Passed = s1.step.Response.StatusCode > 0 && s1.step.Response.StatusCode < 500
	s1.step.Note = "clean, cache-busted reference request"
	finding.Steps = append(finding.Steps, *s1.step)

	// --- Step 2: isolated canary injection ----------------------------------
	// The shared cache key may already be warm — from unrelated real
	// traffic, or (during an automated scan→verify chain) from the
	// fuzzer's own earlier probing of this same URL. If so, the injection
	// request below would just get served the existing cached entry
	// without ever reaching the origin, making the canary "not reflected"
	// for reasons that have nothing to do with whether the probe is
	// actually exploitable. So: wait out any warm entry first.
	staleNote := v.ensureStale(cacheKeyURL)

	probeSpec, err := buildProbeSpec(cacheKeyURL, probe, value, canary)
	if err != nil {
		return nil, fmt.Errorf("step 2 (canary injection) build failed: %w", err)
	}
	s2, err := v.send("canary-injection", probeSpec)
	if err != nil {
		return nil, fmt.Errorf("step 2 (canary injection) failed: %w", err)
	}
	canaryReflectedLive := containsCanary(s2, canary)
	s2.step.Passed = canaryReflectedLive
	if canaryReflectedLive {
		s2.step.Note = "canary reflected in the direct response (necessary precondition — does not by itself prove caching)" + staleNote
	} else {
		s2.step.Note = "canary NOT reflected even in the direct response; this input likely isn't the unkeyed cause — stopping here" + staleNote
	}
	finding.Steps = append(finding.Steps, *s2.step)
	if !canaryReflectedLive {
		finding.Confirmed = false
		finding.Severity = "false-positive"
		finding.Summary = "canary did not reflect in the direct injection response; the fuzzer's delta signal likely came from something other than this input"
		return finding, nil
	}

	// --- Step 3: clean cross-client replay -----------------------------------
	s3, err := v.send("clean-replay", httpx.Spec{Method: "GET", URL: cacheKeyURL})
	if err != nil {
		return nil, fmt.Errorf("step 3 (clean replay) failed: %w", err)
	}
	cacheHit := isCacheHit(s3.step.Response)
	canaryInClean := containsCanary(s3, canary)
	s3.step.Passed = cacheHit && canaryInClean
	switch {
	case canaryInClean && cacheHit:
		s3.step.Note = "cache HIT, and a clean request (no canary sent) received the canary back — cache poisoning confirmed pending expiry check"
	case canaryInClean && !cacheHit:
		s3.step.Note = "canary present but response signals a cache MISS/no cache-status header — likely not a real cache hit (could be sticky routing); treating as unconfirmed"
	default:
		s3.step.Note = "clean replay did not contain the canary — the poisoned response was not served to other clients"
	}
	finding.Steps = append(finding.Steps, *s3.step)
	if !s3.step.Passed {
		finding.Confirmed = false
		finding.Severity = "false-positive"
		finding.Summary = "no evidence the cache served the canary-influenced response back to a clean client"
		return finding, nil
	}

	// --- Step 4: TTL / isolation expiry --------------------------------------
	ttlNote := ""
	if v.TTLWait > 0 {
		time.Sleep(v.TTLWait)
	} else {
		ttlNote = " (TTLWait=0: expiry was not meaningfully exercised — set --ttl-wait to the path's real TTL for a trustworthy expiry check)"
	}
	s4, err := v.send("expiry-check", httpx.Spec{Method: "GET", URL: cacheKeyURL})
	if err != nil {
		return nil, fmt.Errorf("step 4 (expiry check) failed: %w", err)
	}
	canaryStillPresent := containsCanary(s4, canary)
	s4.step.Passed = !canaryStillPresent
	if canaryStillPresent {
		s4.step.Note = "canary STILL present after TTL wait — entry did not expire as expected; flagging as suspected rather than confirmed" + ttlNote
	} else {
		s4.step.Note = "canary cleared after TTL wait, consistent with a transient cache entry (not a coincidental permanent artifact)" + ttlNote
	}
	finding.Steps = append(finding.Steps, *s4.step)

	if s4.step.Passed {
		finding.Confirmed = true
		finding.Severity = "confirmed-poisoning"
		finding.Summary = fmt.Sprintf(
			"CONFIRMED: probe %q (%s) poisons the cache for %s — a clean client received attacker-controlled content, and the entry expired as expected afterward.",
			probe.Name, probe.Category, cacheKeyURL)
	} else {
		finding.Confirmed = false
		finding.Severity = "suspected"
		finding.Summary = fmt.Sprintf(
			"SUSPECTED (steps 1-3 passed, expiry not observed): probe %q poisoned %s; canary did not clear within TTLWait=%s.",
			probe.Name, cacheKeyURL, v.TTLWait)
	}
	return finding, nil
}

func (v *Verifier) urls(path string) (busted, cacheKey string, err error) {
	u, err := url.Parse(v.Client.Target.BaseURL)
	if err != nil {
		return "", "", err
	}
	u.Path = joinPathV(u.Path, path)
	cacheKeyURL := u.String()

	bustedU := *u
	q := bustedU.Query()
	q.Set("_cf_bust", busterToken())
	bustedU.RawQuery = q.Encode()
	return bustedU.String(), cacheKeyURL, nil
}

// ensureStale makes exactly ONE plain, unmutated GET to the shared
// cache-key URL to observe its current state, then sleeps just long
// enough for that entry to expire before step 2's canary injection is
// sent as the very next request.
//
// This deliberately does NOT poll in a loop: a loop of plain GETs would
// itself keep re-populating the slot with clean content on every MISS it
// causes, so the canary injection that follows would almost always land
// on a HIT of that clean entry rather than a MISS that reaches the
// origin with the mutation applied. Real blind cache-poisoning attacks
// face exactly this constraint — you get one shot at the MISS window
// right after expiry — so the verifier mirrors that rather than hiding
// it behind a convenient-but-misleading retry loop.
//
// Timing is estimated from an Age response header when the cache exposes
// one (remaining = TTLWait - Age); otherwise it falls back to sleeping
// the full TTLWait, which is correct if the single observation GET above
// just caused a MISS (freshest possible case) but may sleep longer than
// strictly necessary if the entry was already older than that.
func (v *Verifier) ensureStale(cacheKeyURL string) string {
	if v.TTLWait <= 0 {
		return " [TTLWait=0: no attempt made to land in a fresh MISS window — injection may hit a pre-existing warm entry]"
	}

	res, err := v.Client.Do(httpx.Spec{Method: "GET", URL: cacheKeyURL})
	if err != nil {
		return fmt.Sprintf(" [stale-check observation failed: %v]", err)
	}
	sig := diffmask.BuildSignature(res.Resp, res.Body, v.Masker, int64(res.Latency))

	remaining := v.TTLWait
	note := fmt.Sprintf(" [observed cache-status=%q with no Age header; slept full ttl-wait=%s before injecting]", sig.CacheStatus, v.TTLWait)
	if ageStr := res.Resp.Header.Get("Age"); ageStr != "" {
		if age, perr := time.ParseDuration(ageStr + "s"); perr == nil {
			remaining = v.TTLWait - age
			if remaining < 0 {
				remaining = 0
			}
			note = fmt.Sprintf(" [observed cache-status=%q age=%s; slept %s to land injection in the post-expiry MISS window]", sig.CacheStatus, age, remaining)
		}
	}
	time.Sleep(remaining + 150*time.Millisecond) // small buffer past the estimated expiry instant
	return note
}

func (v *Verifier) send(name string, spec httpx.Spec) (*stepResult, error) {
	res, err := v.Client.Do(spec)
	if err != nil {
		return nil, err
	}
	sig := diffmask.BuildSignature(res.Resp, res.Body, v.Masker, int64(res.Latency))
	return &stepResult{
		step: &types.VerifyStep{Name: name, Request: res.Raw, Response: sig},
		body: res.Body,
	}, nil
}

// buildProbeSpec mutates a request per probe/value with the canary token
// substituted in, targeting the shared cache-key URL. Only header, cookie,
// and query probes are supported here: those are the slots where a canary
// can be safely isolated to exactly one request without ambiguity. Path/
// method probes are fuzzer-only (they still feed findings, just without
// automated poisoning verification — flag them for manual follow-up).
func buildProbeSpec(cacheKeyURL string, probe types.Probe, value, canary string) (httpx.Spec, error) {
	val := strings.ReplaceAll(value, "{{canary}}", canary)
	u, err := url.Parse(cacheKeyURL)
	if err != nil {
		return httpx.Spec{}, err
	}
	spec := httpx.Spec{Method: "GET", Headers: map[string]string{}, Cookies: map[string]string{}}
	switch probe.Kind {
	case types.KindHeader:
		spec.HeaderOrder = []string{probe.Slot}
		spec.Headers[probe.Slot] = val
	case types.KindCookie:
		spec.Cookies[probe.Slot] = val
	case types.KindQuery:
		q := u.Query()
		q.Set(probe.Slot, val)
		u.RawQuery = q.Encode()
	default:
		return httpx.Spec{}, fmt.Errorf("probe kind %q is not supported for canary injection (only header/cookie/query carry a safely isolated canary)", probe.Kind)
	}
	spec.URL = u.String()
	return spec, nil
}

func containsCanary(sr *stepResult, canary string) bool {
	if strings.Contains(string(sr.body), canary) {
		return true
	}
	for _, v := range sr.step.Response.Headers {
		if strings.Contains(v, canary) {
			return true
		}
	}
	return false
}

func isCacheHit(sig types.ResponseSignature) bool {
	return strings.Contains(strings.ToLower(sig.CacheStatus), "hit")
}

func newCanary() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "cf-" + hex.EncodeToString(b), nil
}

func busterToken() string {
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func joinPathV(a, b string) string {
	if a == "" {
		return b
	}
	if strings.HasSuffix(a, "/") && strings.HasPrefix(b, "/") {
		return a + b[1:]
	}
	if !strings.HasSuffix(a, "/") && !strings.HasPrefix(b, "/") {
		return a + "/" + b
	}
	return a + b
}
