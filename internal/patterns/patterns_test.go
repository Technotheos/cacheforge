package patterns

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultProbesAreWellFormed(t *testing.T) {
	probes := Default()
	if len(probes) == 0 {
		t.Fatal("expected a non-empty default pattern pack")
	}
	seen := map[string]bool{}
	for _, p := range probes {
		if p.Name == "" {
			t.Fatalf("probe with empty name: %+v", p)
		}
		if seen[p.Name] {
			t.Fatalf("duplicate probe name: %s", p.Name)
		}
		seen[p.Name] = true
		if len(p.Values) == 0 {
			t.Fatalf("probe %s has no values", p.Name)
		}
		if p.CanaryCapable {
			found := false
			for _, v := range p.Values {
				if containsToken(v) {
					found = true
				}
			}
			if !found {
				t.Fatalf("probe %s marked CanaryCapable but has no {{canary}} value", p.Name)
			}
		}
	}
}

func containsToken(s string) bool {
	return len(s) >= len("{{canary}}") && (indexOf(s, "{{canary}}") >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestLoadYAMLAndJSON(t *testing.T) {
	dir := t.TempDir()

	yamlPath := filepath.Join(dir, "pack.yaml")
	yamlContent := `
name: test-pack
version: "1.0"
probes:
  - name: custom-header
    category: unkeyed-header
    kind: header
    slot: X-Custom
    values: ["{{canary}}"]
    canary_capable: true
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o644); err != nil {
		t.Fatal(err)
	}
	pack, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load(yaml) failed: %v", err)
	}
	if len(pack.Probes) != 1 || pack.Probes[0].Name != "custom-header" {
		t.Fatalf("unexpected YAML pack contents: %+v", pack)
	}

	jsonPath := filepath.Join(dir, "pack.json")
	jsonContent := `{"name":"test-pack-json","version":"1.0","probes":[{"name":"p1","category":"param-cloak","kind":"query","slot":"x","values":["1"]}]}`
	if err := os.WriteFile(jsonPath, []byte(jsonContent), 0o644); err != nil {
		t.Fatal(err)
	}
	pack2, err := Load(jsonPath)
	if err != nil {
		t.Fatalf("Load(json) failed: %v", err)
	}
	if len(pack2.Probes) != 1 || pack2.Probes[0].Name != "p1" {
		t.Fatalf("unexpected JSON pack contents: %+v", pack2)
	}

	merged, err := LoadMany([]string{yamlPath, jsonPath})
	if err != nil {
		t.Fatalf("LoadMany failed: %v", err)
	}
	if len(merged) != 2 {
		t.Fatalf("expected 2 merged probes, got %d", len(merged))
	}
}
