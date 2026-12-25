// Package report exports fuzzer results and verifier findings as
// deterministic, replayable artifacts: a full JSON dump (for tooling/CI)
// and a human-readable Markdown write-up per confirmed finding, complete
// with a ready-to-run curl reproduction and a regression-test skeleton.
package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"cacheforge/internal/types"
)

// RunReport is the top-level exported document for a full run.
type RunReport struct {
	Target       string              `json:"target"`
	Path         string              `json:"path"`
	ProbeResults []types.ProbeResult `json:"probe_results"`
	Findings     []types.Finding     `json:"findings"`
	InterestingN int                 `json:"interesting_count"`
	ConfirmedN   int                 `json:"confirmed_count"`
}

// Build assembles a RunReport from raw pipeline output.
func Build(target, path string, results []types.ProbeResult, findings []types.Finding) RunReport {
	r := RunReport{Target: target, Path: path, ProbeResults: results, Findings: findings}
	for _, pr := range results {
		if pr.Interesting {
			r.InterestingN++
		}
	}
	for _, f := range findings {
		if f.Confirmed {
			r.ConfirmedN++
		}
	}
	return r
}

// WriteJSON writes the full run report as pretty JSON to outDir/report.json.
func WriteJSON(r RunReport, outDir string) (string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(outDir, "report.json")
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// WriteFindingsMarkdown writes one Markdown write-up per finding plus an
// index file, to outDir/findings/. Every finding is written (confirmed,
// suspected, and false-positive) so the audit trail is complete.
func WriteFindingsMarkdown(findings []types.Finding, outDir string) ([]string, error) {
	dir := filepath.Join(outDir, "findings")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var written []string

	sorted := append([]types.Finding{}, findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		rank := func(sev string) int {
			switch sev {
			case "confirmed-poisoning":
				return 0
			case "suspected":
				return 1
			default:
				return 2
			}
		}
		return rank(sorted[i].Severity) < rank(sorted[j].Severity)
	})

	var idx strings.Builder
	idx.WriteString("# CacheForge Findings Index\n\n")
	idx.WriteString("| # | Severity | Probe | Category | Cache Key URL |\n")
	idx.WriteString("|---|----------|-------|----------|---------------|\n")

	for i, f := range sorted {
		fname := fmt.Sprintf("%02d-%s-%s.md", i+1, f.Severity, slug(f.Probe.Name))
		fpath := filepath.Join(dir, fname)
		md := renderFindingMarkdown(f)
		if err := os.WriteFile(fpath, []byte(md), 0o644); err != nil {
			return nil, err
		}
		written = append(written, fpath)
		idx.WriteString(fmt.Sprintf("| %d | %s | %s | %s | `%s` |\n",
			i+1, f.Severity, f.Probe.Name, f.Probe.Category, f.CacheKeyURL))
	}

	idxPath := filepath.Join(dir, "README.md")
	if err := os.WriteFile(idxPath, []byte(idx.String()), 0o644); err != nil {
		return nil, err
	}
	written = append([]string{idxPath}, written...)
	return written, nil
}

func renderFindingMarkdown(f types.Finding) string {
	var b strings.Builder
	title := "Finding"
	switch f.Severity {
	case "confirmed-poisoning":
		title = "CONFIRMED cache poisoning"
	case "suspected":
		title = "Suspected cache poisoning (unconfirmed expiry)"
	case "false-positive":
		title = "Ruled out (false positive)"
	}
	fmt.Fprintf(&b, "# %s: %s\n\n", title, f.Probe.Name)
	fmt.Fprintf(&b, "- **Category:** %s\n", f.Probe.Category)
	fmt.Fprintf(&b, "- **Cache key URL:** `%s`\n", f.CacheKeyURL)
	fmt.Fprintf(&b, "- **Probe slot:** `%s` = `%s`\n", f.Probe.Slot, f.Value)
	fmt.Fprintf(&b, "- **Canary token:** `%s`\n", f.CanaryToken)
	fmt.Fprintf(&b, "- **Timestamp:** %s\n", f.Timestamp.Format("2006-01-02T15:04:05Z07:00"))
	fmt.Fprintf(&b, "- **Description:** %s\n\n", f.Probe.Description)
	fmt.Fprintf(&b, "## Summary\n\n%s\n\n", f.Summary)

	fmt.Fprintf(&b, "## Evidence trail (4-step verifier)\n\n")
	for i, s := range f.Steps {
		status := "FAIL"
		if s.Passed {
			status = "PASS"
		}
		fmt.Fprintf(&b, "### Step %d: %s — %s\n\n", i+1, s.Name, status)
		fmt.Fprintf(&b, "%s\n\n", s.Note)
		fmt.Fprintf(&b, "**Request:**\n\n```\n%s\n```\n\n", renderRaw(s.Request))
		fmt.Fprintf(&b, "**Response signature:**\n\n```\nstatus=%d  content-length=%d  cache-status=%q  vary=%q  body-hash=%s\n```\n\n",
			s.Response.StatusCode, s.Response.ContentLength, s.Response.CacheStatus, s.Response.Vary, s.Response.BodyHash)
	}

	fmt.Fprintf(&b, "## Reproduce with curl\n\n")
	if len(f.Steps) >= 2 {
		fmt.Fprintf(&b, "```bash\n# Step 2: canary injection (writes the poisoned entry)\n%s\n\n# Step 3: clean replay (should NOT contain the canary on a fixed cache)\n%s\n```\n\n",
			toCurl(f.Steps[1].Request), toCurl(f.Steps[min(2, len(f.Steps)-1)].Request))
	}

	fmt.Fprintf(&b, "## Suggested regression test\n\n")
	fmt.Fprintf(&b, "```go\nfunc TestCacheForge_%s(t *testing.T) {\n\t// Re-run via: cacheforge verify --target <url> --path %q \\\n\t//   --probe %q --value %q\n\t// Finding must come back Confirmed == false after the fix ships.\n}\n```\n",
		slug(f.Probe.Name), f.CacheKeyURL, f.Probe.Name, f.Value)

	return b.String()
}

func renderRaw(r types.RawRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", r.Method, r.URL)
	for _, h := range r.HeaderOrder {
		for _, v := range r.Headers[h] {
			fmt.Fprintf(&b, "%s: %s\n", h, v)
		}
	}
	if r.Body != "" {
		fmt.Fprintf(&b, "\n%s\n", r.Body)
	}
	return b.String()
}

func toCurl(r types.RawRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "curl -i -sS -X %s", r.Method)
	for _, h := range r.HeaderOrder {
		for _, v := range r.Headers[h] {
			fmt.Fprintf(&b, " \\\n  -H %s", shellQuote(h+": "+v))
		}
	}
	if r.Body != "" {
		fmt.Fprintf(&b, " \\\n  --data %s", shellQuote(r.Body))
	}
	fmt.Fprintf(&b, " \\\n  %s", shellQuote(r.URL))
	return b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func slug(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, " ", "-")
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
