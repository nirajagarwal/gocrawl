package server

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nirajagarwal/gocrawl/pkg/gocrawl"
)

type ScrapeToolInput struct {
	URL      string `json:"url" jsonschema:"Target http/https URL to scrape into clean Markdown"`
	FitQuery string `json:"fit_query,omitempty" jsonschema:"Optional BM25 query to return ancestor-preserving Fit Markdown"`
	HTTPOnly bool   `json:"http_only,omitempty" jsonschema:"Skip headless browser escalation when true"`
}

type CrawlToolInput struct {
	SeedURL   string `json:"seed_url" jsonschema:"Starting URL for multi-page crawl"`
	MaxPages  int    `json:"max_pages,omitempty" jsonschema:"Maximum number of pages to crawl (default 10)"`
	MaxDepth  int    `json:"max_depth,omitempty" jsonschema:"Maximum link depth from seed (default 2)"`
	Query     string `json:"query,omitempty" jsonschema:"Optional relevance query for BestFirst link scoring and Fit Markdown"`
}

type ExtractToolInput struct {
	URL        string `json:"url" jsonschema:"Target URL to extract structured JSON from"`
	JSONSchema string `json:"json_schema" jsonschema:"JSON Schema string describing the object properties to extract"`
}

type DiffToolInput struct {
	URL string `json:"url" jsonschema:"Target URL to re-crawl and compute section-level Merkle diffs against previous snapshot"`
}

// NewMCPServer builds a standard Model Context Protocol server exposing gocrawl's tools.
func NewMCPServer(eng *gocrawl.Engine) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "gocrawl",
		Version: "0.1.0",
	}, nil)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "scrape_url",
		Description: "Scrapes a URL using adaptive Tier 0-3 escalation into clean, prompt-injection-sanitized Markdown",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ScrapeToolInput) (*mcp.CallToolResult, any, error) {
		mode := gocrawl.ModeAuto
		if in.HTTPOnly {
			mode = gocrawl.ModeHTTPOnly
		}
		res, err := eng.Scrape(ctx, gocrawl.ScrapeRequest{
			URL:      in.URL,
			Mode:     mode,
			FitQuery: in.FitQuery,
		})
		if err != nil {
			return nil, nil, err
		}
		md := res.Markdown
		if in.FitQuery != "" && res.FitMarkdown != "" {
			md = res.FitMarkdown
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: md}},
		}, nil, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "crawl_site",
		Description: "Crawls multiple pages from a seed URL using BFS or BestFirst query scoring",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in CrawlToolInput) (*mcp.CallToolResult, any, error) {
		maxP := in.MaxPages
		if maxP <= 0 {
			maxP = 10
		}
		maxD := in.MaxDepth
		if maxD <= 0 {
			maxD = 2
		}
		strat := gocrawl.StrategyBFS
		if in.Query != "" {
			strat = gocrawl.StrategyBestFirst
		}
		var out strings.Builder
		for res, err := range eng.CrawlStream(ctx, gocrawl.CrawlRequest{
			Seeds:      []string{in.SeedURL},
			Strategy:   strat,
			MaxPages:   maxP,
			MaxDepth:   maxD,
			ScoreQuery: in.Query,
		}) {
			if err != nil || res == nil {
				continue
			}
			out.WriteString("---\nURL: " + res.CanonicalURL + " (" + res.ResolvedTier + ")\n\n")
			if in.Query != "" && res.FitMarkdown != "" {
				out.WriteString(res.FitMarkdown + "\n\n")
			} else {
				out.WriteString(res.Markdown + "\n\n")
			}
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: out.String()}},
		}, nil, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "extract_structured",
		Description: "Extracts schema-validated JSON from a URL using cached Cascadia CSS selectors with MLX self-healing",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ExtractToolInput) (*mcp.CallToolResult, any, error) {
		res, err := eng.Scrape(ctx, gocrawl.ScrapeRequest{
			URL:           in.URL,
			ExtractSchema: json.RawMessage(in.JSONSchema),
		})
		if err != nil {
			return nil, nil, err
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(res.ExtractedJSON)}},
		}, nil, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "diff_since_last_crawl",
		Description: "Re-crawls a URL and returns only newly added or modified Markdown sections via binary Merkle diffing",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in DiffToolInput) (*mcp.CallToolResult, any, error) {
		res, err := eng.Scrape(ctx, gocrawl.ScrapeRequest{URL: in.URL})
		if err != nil {
			return nil, nil, err
		}
		b, _ := json.MarshalIndent(res.Diff, "", "  ")
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(b)}},
		}, nil, nil
	})

	return srv
}

func RunMCPStdio(ctx context.Context, eng *gocrawl.Engine) error {
	srv := NewMCPServer(eng)
	return srv.Run(ctx, &mcp.StdioTransport{})
}
