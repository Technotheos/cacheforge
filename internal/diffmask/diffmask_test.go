package diffmask

import (
	"testing"

	"cacheforge/internal/types"
)

func TestMaskNormalizesNoise(t *testing.T) {
	m, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	a := []byte(`{"generated_at":"2026-12-25T10:00:00Z","body":"hello"}`)
	b := []byte(`{"generated_at":"2026-12-25T10:00:07Z","body":"hello"}`)
	if m.Hash(a) != m.Hash(b) {
		t.Fatalf("expected timestamps to be masked to equal hashes, got different hashes")
	}
}

func TestMaskDetectsRealChange(t *testing.T) {
	m, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	a := []byte(`{"body":"hello"}`)
	b := []byte(`{"body":"goodbye"}`)
	if m.Hash(a) == m.Hash(b) {
		t.Fatalf("expected genuinely different bodies to hash differently")
	}
}

func TestCompareIgnoresNoisyHeaders(t *testing.T) {
	baseline := types.ResponseSignature{
		StatusCode: 200, ContentLength: 10, BodyHash: "x",
		Headers: map[string]string{"age": "0", "etag": "W/\"abc\""},
	}
	mutated := types.ResponseSignature{
		StatusCode: 200, ContentLength: 10, BodyHash: "x",
		Headers: map[string]string{"age": "5", "etag": "W/\"abc\""},
	}
	d := Compare(baseline, mutated, map[string]bool{"age": true})
	if d.Any() {
		t.Fatalf("expected no delta once 'age' is marked noisy, got %+v", d)
	}
}

func TestCompareFlagsRealHeaderChange(t *testing.T) {
	baseline := types.ResponseSignature{
		StatusCode: 200, Headers: map[string]string{"vary": "Accept-Encoding"},
	}
	mutated := types.ResponseSignature{
		StatusCode: 200, Headers: map[string]string{"vary": "Accept-Encoding, X-Forwarded-Host"},
		Vary: "Accept-Encoding, X-Forwarded-Host",
	}
	d := Compare(baseline, mutated, map[string]bool{})
	if !d.Any() {
		t.Fatalf("expected a delta for changed Vary header")
	}
	if !d.VaryChanged {
		t.Fatalf("expected VaryChanged=true, got %+v", d)
	}
}
