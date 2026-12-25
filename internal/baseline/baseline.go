// Package baseline sends clean, cache-busted requests to measure normal
// response variance ("jitter") so the fuzzer and verifier can tell a real
// state delta apart from ordinary dynamic noise (timestamps, request IDs,
// rotating ad slots, etc.).
package baseline

import (
	"fmt"
	"math/rand"
	"net/url"
	"time"

	"cacheforge/internal/diffmask"
	"cacheforge/internal/httpx"
	"cacheforge/internal/types"
)

// Profiler builds a types.Baseline for a given path by sampling it
// repeatedly with a unique cache-buster query param each time, so every
// sample is guaranteed a fresh cache entry (or origin hit) and reflects
// genuine response variance rather than a single cached snapshot.
type Profiler struct {
	Client  *httpx.Client
	Masker  *diffmask.Masker
	Samples int
}

// New constructs a Profiler with a sane default sample count.
func New(client *httpx.Client, masker *diffmask.Masker, samples int) *Profiler {
	if samples <= 0 {
		samples = 5
	}
	return &Profiler{Client: client, Masker: masker, Samples: samples}
}

// Run profiles path (relative to target.BaseURL, e.g. "/") and returns a
// Baseline: a reference signature (from the first sample) plus the set of
// headers observed to differ across samples (marked "noisy" and excluded
// from future diffing).
func (p *Profiler) Run(path string) (*types.Baseline, error) {
	base, err := url.Parse(p.Client.Target.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("parsing base URL: %w", err)
	}
	base.Path = joinPath(base.Path, path)

	var sigs []types.ResponseSignature
	for i := 0; i < p.Samples; i++ {
		u := *base
		q := u.Query()
		q.Set("_cf_bust", busterToken())
		u.RawQuery = q.Encode()

		res, err := p.Client.Do(httpx.Spec{Method: "GET", URL: u.String()})
		if err != nil {
			return nil, fmt.Errorf("baseline sample %d: %w", i, err)
		}
		sig := diffmask.BuildSignature(res.Resp, res.Body, p.Masker, int64(res.Latency))
		sigs = append(sigs, sig)
	}

	noisy := map[string]bool{}
	ref := sigs[0]
	for _, s := range sigs[1:] {
		if s.StatusCode != ref.StatusCode {
			// Status changing across clean samples means the endpoint isn't
			// stable enough to baseline reliably; surface it rather than
			// silently masking.
			return nil, fmt.Errorf("unstable baseline: status varied %d vs %d on clean requests", ref.StatusCode, s.StatusCode)
		}
		for k, v := range ref.Headers {
			if s.Headers[k] != v {
				noisy[k] = true
			}
		}
		for k, v := range s.Headers {
			if ref.Headers[k] != v {
				noisy[k] = true
			}
		}
		if s.BodyHash != ref.BodyHash {
			// Body differs even after masking known-noise patterns. Don't
			// silently swallow this — it means either the masker needs a
			// pattern added for this target, or the page is genuinely
			// non-deterministic in a way that will cause false positives.
			noisy["__body__"] = true
		}
	}

	return &types.Baseline{
		Reference:    ref,
		NoisyHeaders: noisy,
		Samples:      p.Samples,
		BuiltAt:      time.Now().UTC(),
	}, nil
}

func busterToken() string {
	return fmt.Sprintf("%d%04d", time.Now().UnixNano(), rand.Intn(10000))
}

func joinPath(a, b string) string {
	if a == "" {
		return b
	}
	if a[len(a)-1] == '/' && len(b) > 0 && b[0] == '/' {
		return a + b[1:]
	}
	if a[len(a)-1] != '/' && (len(b) == 0 || b[0] != '/') {
		return a + "/" + b
	}
	return a + b
}
