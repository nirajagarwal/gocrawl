# gocrawl

High-performance, pure-Go (`CGO_ENABLED=0`) AI web crawler, Markdown compiler, incremental Merkle diff store, Unix/HTTP daemon, and MCP server—optimized for Apple Silicon / Unified Memory as well as headless Linux servers.

## Key Capabilities

- **4-Tier Adaptive Acquisition (`internal/acquire`):**
  - **Tier 0:** Negotiates `Accept: text/markdown` (e.g. Cloudflare *Markdown for Agents*) and conditional `ETag` `304 Not Modified` responses with zero HTML parse CPU.
  - **Tier 1:** Chrome JA3/JA4 TLS + HTTP/2 client (`uTLS`) with Next.js RSC (`self.__next_f.push`), `__NEXT_DATA__`, and `application/ld+json` hydration sniffing.
  - **Tier 2 / Tier 3:** Lazy CDP escalation (`go-rod`) supporting Lightpanda and `chrome-headless-shell` with heavy-asset blocking, event-driven `MutationObserver` quiescence, `getComputedStyle` visibility pruning, and live XHR `application/json` tapping.
- **Prompt-Injection-Safe Markdown & BM25 Pruning (`internal/pipeline`):**
  - Strips CSS-hidden (`display:none`, `opacity:0`, `visibility:hidden`, `font-size:0`), `aria-hidden`, `[hidden]`, code line-number gutters, and invisible zero-width/bidi/tag Unicode characters.
  - 3-page warmup cross-page subtree boilerplate deduplication, 2D `rowspan`/`colspan` GFM table expansion, `[1]` reference-link compaction, and ancestor-preserving (`H1 -> H2 -> H3`) Okapi BM25 `FitMarkdown`.
- **3-Budget OS Memory-Pressure Scheduler (`internal/scheduler`):**
  - Orthogonal permits for HTTP sockets, reusable browser tabs, and single-flight SLM inference—backed by native macOS `kern.memorystatus_vm_pressure_level` + `vm_stat` `Pageouts` and Linux PSI (`/proc/pressure/memory`).
- **Self-Healing Structured JSON Extraction (`internal/extract`):**
  - Synthesizes `Cascadia` CSS selectors once per `(domain, schema)` (`~0.2 ms/page`), validates via Draft 2020-12 JSON Schema, and automatically re-synthesizes selectors on frontend CSS drift using either an active local OpenAI-compatible server or an idle-expiring (`45s` TTL) `mlx_lm.server` worker.
- **Dictionary-Compressed Storage & Section Merkle Diffs (`internal/store`):**
  - Pure-Go SQLite WAL (`modernc.org/sqlite`) with automatic per-domain `zstd` dictionary training (`klauspost/compress/zstd`) and packed 8-byte `blake3` section digests to emit only changed sections on re-crawls.
- **Post-DNS SSRF & Enclave Isolation (`internal/security`):**
  - Resolves and validates candidate `netip.Addr` values prior to socket connect (preventing DNS-rebinding TOCTOU attacks), with optional `AllowedEnclaveCIDRs` and `OfflineEnclaveOnly` policies.

## Build & Test

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/gocrawl ./cmd/gocrawl
CGO_ENABLED=0 go test -v ./...
```

## CLI Usage

```bash
# Scrape a URL to clean Markdown (or pass -fit for query-pruned Fit Markdown, -json for full telemetry)
./bin/gocrawl scrape https://developers.cloudflare.com/agents/
./bin/gocrawl scrape -fit "durable state" https://developers.cloudflare.com/agents/

# Stream a multi-page BestFirst deep crawl as NDJSON
./bin/gocrawl crawl -max-pages 20 -max-depth 2 -query "concurrency" https://go.dev/doc/

# Schema-validated structured JSON extraction with selector caching & self-healing
./bin/gocrawl extract -schema '{"type":"object","required":["title"],"properties":{"title":{"type":"string"}}}' https://example.com

# Compute section-level Merkle diffs against the previous crawl snapshot
./bin/gocrawl diff https://developers.cloudflare.com/agents/

# Run as a local Unix-socket / HTTP daemon or MCP stdio server
./bin/gocrawl daemon -listen unix:///tmp/gocrawl.sock
./bin/gocrawl mcp
```

## Embeddable Go SDK

```go
package main

import (
	"context"
	"fmt"
	"github.com/nirajagarwal/gocrawl/pkg/gocrawl"
)

func main() {
	eng, _ := gocrawl.NewEngine(gocrawl.WithDBPath("crawl.db"))
	defer eng.Close()

	res, _ := eng.Scrape(context.Background(), gocrawl.ScrapeRequest{
		URL:      "https://developers.cloudflare.com/agents/",
		FitQuery: "agents",
	})
	fmt.Println(res.ResolvedTier, len(res.Sections), "sections")
}
```
