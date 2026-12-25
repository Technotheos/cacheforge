# CacheForge

A feedback-guided differential HTTP fuzzer and cache-poisoning verifier,
written in Go. CacheForge finds discrepancies between a caching layer
(CDN/proxy) and its origin using safe, canary-based testing — not blind
brute force — and turns every confirmed bug into a deterministic,
replayable regression test.

> **Status:** v1 (this repo). Concurrent worker pool, YAML/JSON pattern
> runner, diff masker, 4-step poisoning verifier, and a local Dockerized
> Varnish/NGINX test lab. v2 (raw-socket/HTTP2 framing mutations) and v3
> (HAR/writeup-to-pattern-pack ingestion) are not yet implemented — see
> [Roadmap](#roadmap).

## Why "not blind brute force"

Most cache-poisoning testing either (a) throws every known header/param
at every endpoint and eyeballs the diffs, or (b) claims poisoning the
moment a payload shows up in *one* response. Both produce noise. CacheForge
instead:

1. **Profiles jitter first.** Before touching a single mutated input, it
   samples the clean endpoint repeatedly (with cache-busters) to learn
   which headers and body regions vary naturally (timestamps, request
   IDs, rotating content) — so later diffs aren't chasing that noise.
2. **Mutates one slot at a time**, and only *expands* a probe's other
   candidate values once the first value already produced a real,
   non-noise state delta. This is the "feedback-guided" part.
3. **Never calls something "poisoned" from a single reflected payload.**
   An interesting delta is a hypothesis. The 4-step verifier (below) is
   what turns a hypothesis into a finding, using a unique canary token
   scoped to that one test — so a confirmed finding specifically means
   *a clean client, that never sent your payload, received it back from
   the cache.*

## The 4-step poisoning verifier

For a candidate probe (e.g. `X-Forwarded-Host` reflected into a canonical
link), CacheForge runs:

1. **Baseline** — a fresh, cache-busted request. Confirms the endpoint is
   healthy and records a clean reference.
2. **Canary injection** — *one* request to the real, shared cache-key URL,
   carrying the probe's mutation with a unique per-run canary token
   substituted in (e.g. `X-Forwarded-Host: cf-3a9f...example`). This is
   the only "write" CacheForge performs against the shared key.
3. **Clean cross-client replay** — a brand-new request to the exact same
   URL, with no mutation at all, simulating a normal visitor. If the
   canary token shows up here, the cache served attacker-influenced
   content to a client that never asked for it: that's poisoning.
4. **TTL / isolation expiry** — after the configured TTL, a final clean
   request confirms the canary is gone. This rules out false positives
   (e.g. a sticky-routing artifact that never actually clears) and bounds
   the blast radius of the test itself to one TTL window.

Every step's exact request/response is recorded. A finding that fails any
step is still exported — as `suspected` or `false-positive` — so you have
a full audit trail, not just the hits.

### A note on timing (read this before you trust results)

Step 2's injection has to land in the brief window right after the shared
cache entry expires, or it just reads back whatever's already cached and
you'll see a false "not reflected." CacheForge handles this the way a real
blind cache-poisoning attempt has to: it makes one observation request,
estimates the remaining TTL from an `Age` response header (falling back to
the full `--ttl-wait` if there's no `Age` header), sleeps that long, then
fires the injection as the very next request. Set `--ttl-wait` to the
real TTL of the path you're testing — if you don't, `--ttl-wait 0`, timing
isn't exercised at all and this is noted in the finding.

## Safety model

- **`--safe-path-prefix` is a hard rail.** CacheForge refuses to send any
  mutation or canary traffic to a path outside it. It defaults to the
  directory of `--path` if you don't set it explicitly.
- **Canary tokens are unique per verification run** (12 random bytes,
  hex-encoded, prefixed `cf-`) — never a shared or guessable payload.
- **Redirects are never followed automatically.** A 3xx *is* the response
  CacheForge diffs; silently following it would hide exactly the kind of
  bug this tool looks for.
- Only `--verify`'s 4-step sequence ever writes to a shared (non-busted)
  cache key. The fuzzer's exploratory trials each also hit the shared key
  for header/query mutations (that's how you find the bug in the first
  place) — run `scan` against a disposable lab or an environment you're
  authorized to test, same as any active security tool.

**Only point this at systems you own or are explicitly authorized to
test.**

## Install / build

Requires Go 1.22+.

```bash
go build -o cacheforge ./cmd/cacheforge
```

## Quick start: the local lab

Spin up a deliberately vulnerable NGINX origin behind Varnish:

```bash
cd docker && docker compose up -d
```

- Varnish ("the CDN"): `http://localhost:8080`
- NGINX origin directly (bypassing the cache): `http://localhost:8081`

The lab's bug: the origin builds a canonical link from `X-Forwarded-Host`,
which Varnish's default hash does *not* key on (see
`docker/varnish/default.vcl`). Find and confirm it:

```bash
./cacheforge scan \
  --target http://localhost:8080 \
  --path / \
  --verify-interesting \
  --ttl-wait 11s \
  --out ./out
```

(The lab's VCL sets a 10s TTL; `--ttl-wait` should be slightly longer so
the expiry check has actually elapsed.)

Expected output: a `confirmed-poisoning` finding for the
`x-forwarded-host` probe, with the full evidence trail written to
`./out/findings/`.

## Usage

### `scan` — baseline profile + feedback-guided fuzz

```bash
cacheforge scan \
  --target https://cdn.example.test \
  --path /product/123 \
  --pattern-packs patterns/example-custom.yaml \
  --baseline-samples 5 \
  --concurrency 8 \
  --verify-interesting \
  --ttl-wait 30s \
  --out ./out
```

| Flag | Default | Meaning |
|---|---|---|
| `--target` | *(required)* | Base URL of the cache/CDN under test |
| `--path` | `/` | Path to test, relative to `--target` |
| `--safe-path-prefix` | dir of `--path` | Hard scope rail — see [Safety model](#safety-model) |
| `--pattern-packs` | *(built-in)* | Comma-separated YAML/JSON pattern pack paths |
| `--baseline-samples` | `5` | Clean samples for jitter profiling |
| `--concurrency` | `8` | Fuzzer worker pool size |
| `--verify-interesting` | `false` | Auto-run the 4-step verifier on every interesting, canary-capable result |
| `--ttl-wait` | `0` | TTL to wait before each auto-verification's expiry check |
| `--timeout` | `10s` | Per-request timeout |
| `--insecure` | `false` | Skip TLS verification (local lab only) |
| `--out` | `./cacheforge-out` | Output directory |

### `verify` — run the 4-step verifier on one specific probe/value

Use this to re-confirm a specific finding (e.g. from a prior `scan`, or a
hypothesis from a HAR capture / public writeup) without re-running the
whole fuzzer:

```bash
# By name, against the built-in pack or a loaded pattern pack:
cacheforge verify --target https://cdn.example.test --path / \
  --probe x-forwarded-host --ttl-wait 30s

# Ad-hoc, without a pattern pack:
cacheforge verify --target https://cdn.example.test --path / \
  --kind header --slot X-Forwarded-Host --value "{{canary}}.example" \
  --ttl-wait 30s
```

## Writing pattern packs

See `patterns/example-custom.yaml` for a full annotated example. The
shape:

```yaml
name: my-pack
version: "1.0"
probes:
  - name: unique-probe-name
    category: unkeyed-header   # unkeyed-header | param-cloak | path-normalization | vary-mismatch | har-derived | method-quirk
    kind: header                # header | query | cookie | path | method
    slot: X-Forwarded-Host       # header/cookie/query name; omit for path/method
    values: ["literal-value", "{{canary}}-token"]
    unkeyed: true                 # your hypothesis: this input isn't part of the cache key
    canary_capable: true           # at least one value must contain {{canary}} for --verify to work
    description: "..."
```

- `values[0]` is always tried first. Later values are only tried
  (expanded) if `values[0]` already produced a non-noise delta.
- Only `header`, `cookie`, and `query` probes can carry a `{{canary}}`
  token for automated verification — those are the slots where the
  canary can be isolated to exactly one request unambiguously. `path`
  and `method` probes still feed the fuzzer and are useful signal, but
  flag them for manual follow-up rather than `--verify`.

## How the pieces fit together

```
cmd/cacheforge        CLI: scan, verify
internal/types         shared data model (Probe, Finding, Delta, ...)
internal/httpx         thin net/http wrapper: ordered headers, no auto-redirects
internal/diffmask      noise masking + response-signature diffing
internal/baseline      jitter profiler → types.Baseline
internal/patterns      YAML/JSON pattern pack loader + built-in pack
internal/fuzzer        concurrent, feedback-guided mutation engine
internal/verifier      the 4-step poisoning confirmation sequence
internal/report        JSON + per-finding Markdown export, curl repro
docker/                local Varnish + NGINX test lab (docker compose)
patterns/              example pattern pack
```

## Roadmap

- **v2 — raw framing module.** A thin raw-socket / HTTP2 layer for
  header-order and framing-level mutations that `net/http` normalizes
  away before they ever reach the wire (duplicate headers in a specific
  order, malformed-but-accepted request lines, HTTP/2 pseudo-header
  quirks). Planned as an optional Go (or Rust, via FFI) module behind the
  same `types.Probe`/`fuzzer` interfaces — `internal/httpx` is the only
  package that would need a second backend.
- **v3 — live corpus ingestion.** A script to convert disclosed
  cache-poisoning write-ups and HAR captures into versioned
  `har-derived` pattern packs automatically, rather than hand-authoring
  them as in `patterns/example-custom.yaml`.

## Testing

```bash
go test ./...
```

Unit tests cover the noise masker and the pattern-pack loader. The
fuzzer, baseline profiler, and verifier are exercised end-to-end against
the Docker lab (manual, per the Quick Start above) rather than mocked,
since their value is entirely in real HTTP/caching behavior.
