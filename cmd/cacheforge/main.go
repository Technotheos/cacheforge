// Command cacheforge is the CLI for the CacheForge differential HTTP
// fuzzer and cache-poisoning verifier.
//
// Usage:
//
//	cacheforge scan   --target https://cdn.example.test --path / [--pattern-pack p.yaml ...]
//	cacheforge verify --target https://cdn.example.test --path /  --probe x-forwarded-host --value cacheforge-canary.example
//
// "scan" runs baseline profiling + the feedback-guided fuzzer and writes a
// report. "verify" runs the 4-step poisoning verifier on one specific
// probe/value (normally one flagged "interesting" by a prior scan) and
// writes a finding. Add --verify-interesting to scan to automatically
// chain straight into verification for every interesting, canary-capable
// result found.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"cacheforge/internal/baseline"
	"cacheforge/internal/diffmask"
	"cacheforge/internal/fuzzer"
	"cacheforge/internal/httpx"
	"cacheforge/internal/patterns"
	"cacheforge/internal/report"
	"cacheforge/internal/types"
	"cacheforge/internal/verifier"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "scan":
		if err := runScan(args); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "verify":
		if err := runVerify(args); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `cacheforge — differential HTTP fuzzer and cache-poisoning verifier

Commands:
  scan    baseline-profile + feedback-guided fuzz a path, report deltas
  verify  run the 4-step poisoning verifier on one probe/value

Run 'cacheforge <command> -h' for command-specific flags.`)
}

func commonFlags(fs *flag.FlagSet) (target, path, safePrefix *string, timeout *time.Duration, insecure *bool) {
	target = fs.String("target", "", "base URL of the cache/CDN under test (required)")
	path = fs.String("path", "/", "path to test, relative to --target")
	safePrefix = fs.String("safe-path-prefix", "", "restrict ALL traffic to paths under this prefix (defaults to --path's directory if empty)")
	timeout = fs.Duration("timeout", 10*time.Second, "per-request timeout")
	insecure = fs.Bool("insecure", false, "skip TLS verification (local lab only)")
	return
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	target, path, safePrefix, timeout, insecure := commonFlags(fs)
	packs := fs.String("pattern-packs", "", "comma-separated paths to YAML/JSON pattern packs (default: built-in pack)")
	samples := fs.Int("baseline-samples", 5, "number of clean samples for jitter profiling")
	concurrency := fs.Int("concurrency", 8, "fuzzer worker pool size")
	outDir := fs.String("out", "./cacheforge-out", "output directory for report.json and findings/")
	verifyInteresting := fs.Bool("verify-interesting", false, "automatically run the 4-step verifier on every interesting, canary-capable result")
	ttlWait := fs.Duration("ttl-wait", 0, "TTL to wait before the expiry check, when --verify-interesting is set")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" {
		return fmt.Errorf("--target is required")
	}
	if *safePrefix == "" {
		*safePrefix = dirOf(*path)
	}

	cfg := types.TargetConfig{
		BaseURL:            *target,
		SafePathPrefix:     *safePrefix,
		RequestTimeout:     *timeout,
		Concurrency:        *concurrency,
		InsecureSkipVerify: *insecure,
	}
	client := httpx.New(cfg)
	masker, err := diffmask.New(nil)
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "[1/3] baseline & jitter profiling %s%s (%d samples)...\n", *target, *path, *samples)
	bp := baseline.New(client, masker, *samples)
	base, err := bp.Run(*path)
	if err != nil {
		return fmt.Errorf("baseline profiling failed: %w", err)
	}
	fmt.Fprintf(os.Stderr, "      reference status=%d noisy-headers=%v\n", base.Reference.StatusCode, keysOf(base.NoisyHeaders))

	var probes []types.Probe
	if *packs == "" {
		probes = patterns.Default()
		fmt.Fprintf(os.Stderr, "[2/3] using built-in pattern pack (%d probes)\n", len(probes))
	} else {
		probes, err = patterns.LoadMany(strings.Split(*packs, ","))
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "[2/3] loaded %d probes from %s\n", len(probes), *packs)
	}

	fz := fuzzer.New(client, masker, base, *path, *concurrency)
	results, err := fz.Run(probes)
	if err != nil {
		return fmt.Errorf("fuzzing failed: %w", err)
	}
	interesting := 0
	for _, r := range results {
		if r.Interesting {
			interesting++
		}
	}
	fmt.Fprintf(os.Stderr, "[3/3] %d trials complete, %d interesting (non-noise delta)\n", len(results), interesting)

	var findings []types.Finding
	if *verifyInteresting {
		v := verifier.New(client, masker, *ttlWait)
		seen := map[string]bool{}
		for _, r := range results {
			if !r.Interesting || !r.Probe.CanaryCapable || seen[r.Probe.Name] {
				continue
			}
			seen[r.Probe.Name] = true
			// Prefer the probe's own {{canary}}-templated value over
			// whichever literal value happened to trigger the interesting
			// delta: verification requires a value that actually carries
			// the canary token, and fuzzer trial order isn't deterministic
			// (concurrent workers), so r.Value itself may be a non-canary
			// literal even though the probe as a whole is CanaryCapable.
			verifyValue := canaryValue(r.Probe)
			fmt.Fprintf(os.Stderr, "      verifying %s...\n", r.Probe.Name)
			f, err := v.Verify(*path, r.Probe, verifyValue)
			if err != nil {
				fmt.Fprintf(os.Stderr, "      %s: verify error: %v\n", r.Probe.Name, err)
				continue
			}
			findings = append(findings, *f)
			fmt.Fprintf(os.Stderr, "      %s: %s\n", r.Probe.Name, f.Severity)
		}
	}

	rr := report.Build(*target, *path, results, findings)
	jsonPath, err := report.WriteJSON(rr, *outDir)
	if err != nil {
		return err
	}
	mdPaths, err := report.WriteFindingsMarkdown(findings, *outDir)
	if err != nil {
		return err
	}
	fmt.Printf("report: %s\n", jsonPath)
	for _, p := range mdPaths {
		fmt.Printf("finding: %s\n", p)
	}
	return nil
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	target, path, safePrefix, timeout, insecure := commonFlags(fs)
	probeName := fs.String("probe", "", "built-in or pattern-pack probe name to verify (required unless --kind/--slot/--value given directly)")
	packs := fs.String("pattern-packs", "", "comma-separated pattern packs to search for --probe")
	kind := fs.String("kind", "", "ad-hoc probe kind: header|cookie|query (alternative to --probe)")
	slot := fs.String("slot", "", "ad-hoc probe slot name (header/cookie/query name)")
	value := fs.String("value", "", "value to inject; use {{canary}} as the canary placeholder")
	ttlWait := fs.Duration("ttl-wait", 0, "TTL to wait before the expiry check (set to the path's real TTL)")
	outDir := fs.String("out", "./cacheforge-out", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" {
		return fmt.Errorf("--target is required")
	}
	if *safePrefix == "" {
		*safePrefix = dirOf(*path)
	}

	var probe types.Probe
	switch {
	case *probeName != "":
		var all []types.Probe
		var err error
		if *packs == "" {
			all = patterns.Default()
		} else {
			all, err = patterns.LoadMany(strings.Split(*packs, ","))
			if err != nil {
				return err
			}
		}
		found := false
		for _, p := range all {
			if p.Name == *probeName {
				probe = p
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("probe %q not found", *probeName)
		}
		if *value == "" && len(probe.Values) > 0 {
			*value = probe.Values[0]
		}
	case *kind != "" && *slot != "" && *value != "":
		probe = types.Probe{
			Name: "adhoc-" + *slot, Kind: types.Kind(*kind), Slot: *slot,
			Category: types.CategoryHARDerived, CanaryCapable: strings.Contains(*value, "{{canary}}"),
		}
	default:
		return fmt.Errorf("provide either --probe (+ optional --pattern-packs) or --kind/--slot/--value")
	}

	cfg := types.TargetConfig{
		BaseURL:            *target,
		SafePathPrefix:     *safePrefix,
		RequestTimeout:     *timeout,
		InsecureSkipVerify: *insecure,
	}
	client := httpx.New(cfg)
	masker, err := diffmask.New(nil)
	if err != nil {
		return err
	}
	v := verifier.New(client, masker, *ttlWait)

	f, err := v.Verify(*path, probe, *value)
	if err != nil {
		return err
	}
	fmt.Printf("severity: %s\n%s\n", f.Severity, f.Summary)

	rr := report.Build(*target, *path, nil, []types.Finding{*f})
	jsonPath, err := report.WriteJSON(rr, *outDir)
	if err != nil {
		return err
	}
	mdPaths, err := report.WriteFindingsMarkdown([]types.Finding{*f}, *outDir)
	if err != nil {
		return err
	}
	fmt.Printf("report: %s\n", jsonPath)
	for _, p := range mdPaths {
		fmt.Printf("finding: %s\n", p)
	}
	return nil
}

func dirOf(path string) string {
	i := strings.LastIndex(path, "/")
	if i <= 0 {
		return "/"
	}
	return path[:i+1]
}

// canaryValue returns the first of the probe's declared values that
// contains the {{canary}} template token, falling back to Values[0] if the
// probe was (mis)marked CanaryCapable without one.
func canaryValue(p types.Probe) string {
	for _, v := range p.Values {
		if strings.Contains(v, "{{canary}}") {
			return v
		}
	}
	if len(p.Values) > 0 {
		return p.Values[0]
	}
	return ""
}

func keysOf(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
