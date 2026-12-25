// Package patterns loads typed edge-case probes from structured YAML/JSON
// pattern packs: unkeyed headers, parameter cloaking, path normalization
// quirks, Vary mismatches, and HAR/traffic-derived dimensions (v3).
package patterns

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/goccy/go-yaml"

	"cacheforge/internal/types"
)

// Load reads a pattern pack from path, dispatching on extension.
func Load(path string) (*types.PatternPack, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading pattern pack %s: %w", path, err)
	}
	var pack types.PatternPack
	switch {
	case strings.HasSuffix(path, ".yaml"), strings.HasSuffix(path, ".yml"):
		if err := yaml.Unmarshal(data, &pack); err != nil {
			return nil, fmt.Errorf("parsing YAML pattern pack %s: %w", path, err)
		}
	case strings.HasSuffix(path, ".json"):
		if err := json.Unmarshal(data, &pack); err != nil {
			return nil, fmt.Errorf("parsing JSON pattern pack %s: %w", path, err)
		}
	default:
		return nil, fmt.Errorf("unrecognized pattern pack extension for %s (want .json/.yaml/.yml)", path)
	}
	if len(pack.Probes) == 0 {
		return nil, fmt.Errorf("pattern pack %s loaded zero probes", path)
	}
	return &pack, nil
}

// LoadMany loads and merges multiple pattern packs (e.g. the built-in core
// pack plus a site-specific or HAR-derived pack).
func LoadMany(paths []string) ([]types.Probe, error) {
	var all []types.Probe
	for _, p := range paths {
		pack, err := Load(p)
		if err != nil {
			return nil, err
		}
		all = append(all, pack.Probes...)
	}
	return all, nil
}

// Default returns the built-in probe set covering the core bug classes, for
// use when no external pattern pack is supplied.
func Default() []types.Probe {
	return []types.Probe{
		// --- Unkeyed headers ---------------------------------------------
		{
			Name: "x-forwarded-host", Category: types.CategoryUnkeyedHeader, Kind: types.KindHeader,
			Slot: "X-Forwarded-Host", Values: []string{"cacheforge-canary.example", "{{canary}}.example"},
			Unkeyed: true, CanaryCapable: true,
			Description: "Origin may build absolute links/redirects from X-Forwarded-Host without it being part of the cache key.",
		},
		{
			Name: "x-forwarded-scheme", Category: types.CategoryUnkeyedHeader, Kind: types.KindHeader,
			Slot: "X-Forwarded-Scheme", Values: []string{"http", "ftp"}, Unkeyed: true,
			Description: "Scheme-confusion can flip canonical/redirect URLs while cache key ignores it.",
		},
		{
			Name: "x-original-url", Category: types.CategoryUnkeyedHeader, Kind: types.KindHeader,
			Slot: "X-Original-URL", Values: []string{"/admin", "/{{canary}}"}, Unkeyed: true, CanaryCapable: true,
			Description: "Some frameworks route on X-Original-URL/X-Rewrite-URL while the CDN keys on the real path.",
		},
		{
			Name: "x-forwarded-port", Category: types.CategoryUnkeyedHeader, Kind: types.KindHeader,
			Slot: "X-Forwarded-Port", Values: []string{"4321", "0"}, Unkeyed: true,
			Description: "Port reflected into generated links/CORS without being part of the key.",
		},
		{
			Name: "x-http-method-override", Category: types.CategoryUnkeyedHeader, Kind: types.KindHeader,
			Slot: "X-HTTP-Method-Override", Values: []string{"POST", "DELETE"}, Unkeyed: true,
			Description: "Method-override headers can change backend behavior invisibly to the cache key.",
		},

		// --- Parameter cloaking -------------------------------------------
		{
			Name: "duplicate-query-param", Category: types.CategoryParamCloak, Kind: types.KindQuery,
			Slot: "utm_source", Values: []string{"a&utm_source=b", "{{canary}}"}, CanaryCapable: true,
			Description: "Duplicate param names: cache key vs. origin may read first/last occurrence differently.",
		},
		{
			Name: "semicolon-param-separator", Category: types.CategoryParamCloak, Kind: types.KindQuery,
			Slot: "id", Values: []string{"1;x={{canary}}"}, CanaryCapable: true,
			Description: "Some stacks still treat ';' as a query separator; cache normalizers may not.",
		},
		{
			Name: "param-case-cloak", Category: types.CategoryParamCloak, Kind: types.KindQuery,
			Slot: "ID", Values: []string{"{{canary}}"}, CanaryCapable: true,
			Description: "Case-sensitivity mismatch between cache-key normalization and origin param parsing.",
		},

		// --- Path normalization quirks --------------------------------------
		{
			Name: "double-slash", Category: types.CategoryPathNorm, Kind: types.KindPath,
			Slot: "", Values: []string{"//"},
			Description: "Leading/embedded double slashes normalized differently by cache vs. origin router.",
		},
		{
			Name: "dot-segment", Category: types.CategoryPathNorm, Kind: types.KindPath,
			Slot: "", Values: []string{"/./", "/../"},
			Description: "Dot-segment normalization mismatch between proxy and origin.",
		},
		{
			Name: "trailing-slash", Category: types.CategoryPathNorm, Kind: types.KindPath,
			Slot: "", Values: []string{"/"},
			Description: "Trailing slash may or may not be part of the cache key.",
		},
		{
			Name: "path-case", Category: types.CategoryPathNorm, Kind: types.KindPath,
			Slot: "", Values: []string{"__UPPER__"},
			Description: "Case folding mismatch on case-sensitive origins behind a case-insensitive cache.",
		},
		{
			Name: "url-encoded-slash", Category: types.CategoryPathNorm, Kind: types.KindPath,
			Slot: "", Values: []string{"%2f"},
			Description: "Encoded slash decoded by origin but left encoded (or vice versa) by the cache's key builder.",
		},

		// --- Vary mismatches -------------------------------------------------
		{
			Name: "accept-encoding-vary", Category: types.CategoryVaryMismatch, Kind: types.KindHeader,
			Slot: "Accept-Encoding", Values: []string{"identity", "br;q=1.0, gzip;q=0.5", "x-made-up"},
			Description: "Origin varies response on Accept-Encoding details the cache key ignores.",
		},
		{
			Name: "user-agent-vary", Category: types.CategoryVaryMismatch, Kind: types.KindHeader,
			Slot: "User-Agent", Values: []string{"CacheForge/1.0 (+canary)"},
			Description: "Mobile/bot detection changes body without being a keyed dimension.",
		},
		{
			Name: "accept-language-vary", Category: types.CategoryVaryMismatch, Kind: types.KindHeader,
			Slot: "Accept-Language", Values: []string{"xx-XX", "*;q=0.1"},
			Description: "Locale-dependent content varies on a header the CDN doesn't key on by default.",
		},
		{
			Name: "origin-reflection", Category: types.CategoryVaryMismatch, Kind: types.KindHeader,
			Slot: "Origin", Values: []string{"https://cacheforge-canary.example"}, Unkeyed: true,
			Description: "CORS Access-Control-Allow-Origin reflected and cached for all subsequent clients.",
		},
	}
}
