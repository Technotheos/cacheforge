// Package fuzzer implements the feedback-guided mutation engine: one slot
// mutated at a time, only expanding a probe's remaining values when an
// earlier value already triggered a real (non-noise) state delta.
package fuzzer

import (
	"fmt"
	"net/url"
	"strings"
	"sync"

	"cacheforge/internal/diffmask"
	"cacheforge/internal/httpx"
	"cacheforge/internal/types"
)

// Fuzzer runs probes against a path concurrently and diffs every response
// against the supplied baseline.
type Fuzzer struct {
	Client      *httpx.Client
	Masker      *diffmask.Masker
	Baseline    *types.Baseline
	Path        string
	Concurrency int
}

// New constructs a Fuzzer.
func New(client *httpx.Client, masker *diffmask.Masker, baseline *types.Baseline, path string, concurrency int) *Fuzzer {
	if concurrency <= 0 {
		concurrency = 8
	}
	return &Fuzzer{Client: client, Masker: masker, Baseline: baseline, Path: path, Concurrency: concurrency}
}

// job is one (probe, value) trial.
type job struct {
	probe types.Probe
	value string
}

// Run executes probes against f.Path and returns every trial result. Each
// probe starts with only its first value; later values for the same probe
// are only tried (expanded) once an earlier value for that probe produced
// Interesting == true. This keeps the fuzzer "feedback-guided" rather than
// exhaustively trying every listed value for every probe up front.
func (f *Fuzzer) Run(probes []types.Probe) ([]types.ProbeResult, error) {
	if !httpx.InScope(f.Client.Target, f.Path) {
		return nil, fmt.Errorf("path %q is outside safe_path_prefix %q — refusing to fuzz", f.Path, f.Client.Target.SafePathPrefix)
	}

	var (
		mu      sync.Mutex
		results []types.ProbeResult
	)

	jobs := make(chan job)
	var wg sync.WaitGroup
	for w := 0; w < f.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				r, err := f.trial(j)
				if err != nil {
					continue // a single failed request shouldn't abort the run
				}
				mu.Lock()
				results = append(results, *r)
				mu.Unlock()
			}
		}()
	}

	// Feed the first value of every probe up front (these run concurrently);
	// then, as results come back, feed expansion values for any probe whose
	// first trial was interesting. We do this in two passes for simplicity
	// and determinism: pass 1 = first value of each probe, pass 2 =
	// remaining values, but ONLY for probes whose pass-1 result was
	// interesting.
	firstPass := make([]job, 0, len(probes))
	for _, p := range probes {
		if len(p.Values) == 0 {
			continue
		}
		firstPass = append(firstPass, job{probe: p, value: p.Values[0]})
	}
	for _, j := range firstPass {
		jobs <- j
	}
	close(jobs)
	wg.Wait()

	interesting := map[string]bool{}
	for _, r := range results {
		if r.Interesting {
			interesting[r.Probe.Name] = true
		}
	}

	jobs2 := make(chan job)
	var wg2 sync.WaitGroup
	for w := 0; w < f.Concurrency; w++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			for j := range jobs2 {
				r, err := f.trial(j)
				if err != nil {
					continue
				}
				r.Expanded = true
				mu.Lock()
				results = append(results, *r)
				mu.Unlock()
			}
		}()
	}
	for _, p := range probes {
		if !interesting[p.Name] || len(p.Values) < 2 {
			continue
		}
		for _, v := range p.Values[1:] {
			jobs2 <- job{probe: p, value: v}
		}
	}
	close(jobs2)
	wg2.Wait()

	return results, nil
}

// trial sends exactly one mutated request and diffs it against the baseline.
func (f *Fuzzer) trial(j job) (*types.ProbeResult, error) {
	spec, path, err := buildSpec(f.Client.Target.BaseURL, f.Path, j.probe, j.value, "")
	if err != nil {
		return nil, err
	}
	if !httpx.InScope(f.Client.Target, path) {
		return nil, fmt.Errorf("mutated path %q left safe scope", path)
	}

	res, err := f.Client.Do(spec)
	if err != nil {
		return nil, err
	}
	sig := diffmask.BuildSignature(res.Resp, res.Body, f.Masker, int64(res.Latency))

	noisy := f.Baseline.NoisyHeaders
	delta := diffmask.Compare(f.Baseline.Reference, sig, noisy)
	if noisy["__body__"] {
		delta.BodyHashChanged = false
	}

	return &types.ProbeResult{
		Probe:       j.probe,
		Value:       j.value,
		Request:     res.Raw,
		Response:    sig,
		Delta:       delta,
		Interesting: delta.Any(),
	}, nil
}

// buildSpec turns a probe+value into a concrete httpx.Spec, substituting
// {{canary}} in the value if a canary token is supplied, and returns the
// final request path (for scope checking).
func buildSpec(baseURL, path string, probe types.Probe, value, canary string) (httpx.Spec, string, error) {
	val := value
	if canary != "" {
		val = strings.ReplaceAll(val, "{{canary}}", canary)
	}

	u, err := url.Parse(baseURL)
	if err != nil {
		return httpx.Spec{}, "", err
	}
	u.Path = joinPath(u.Path, path)

	spec := httpx.Spec{Method: "GET", HeaderOrder: []string{}, Headers: map[string]string{}, Cookies: map[string]string{}}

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
	case types.KindMethod:
		spec.Method = strings.ToUpper(val)
	case types.KindPath:
		switch val {
		case "__UPPER__":
			u.Path = strings.ToUpper(u.Path)
		case "%2f":
			u.Path = u.Path + "%2f" + "extra"
		default:
			u.Path = u.Path + val
		}
	}

	spec.URL = u.String()
	return spec, u.Path, nil
}

func joinPath(a, b string) string {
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
