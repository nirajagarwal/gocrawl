package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/nirajagarwal/gocrawl/internal/server"
	"github.com/nirajagarwal/gocrawl/pkg/gocrawl"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sub := os.Args[1]
	switch sub {
	case "scrape":
		fs := flag.NewFlagSet("scrape", flag.ExitOnError)
		dbPath := fs.String("db", "gocrawl.db", "SQLite WAL cache database path")
		fitQuery := fs.String("fit", "", "Optional BM25 query for ancestor-preserving Fit Markdown")
		httpOnly := fs.Bool("http-only", false, "Disable headless browser escalation")
		allowPrivate := fs.Bool("allow-private", false, "Allow loopback/RFC1918 local enclave addresses")
		asJSON := fs.Bool("json", false, "Emit full ScrapeResult JSON instead of Markdown")
		xhrTap := fs.Bool("xhr-tap", false, "Capture XHR/Fetch application/json responses on Tier 2/3")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 {
			fmt.Fprintln(os.Stderr, "usage: gocrawl scrape [flags] <url>")
			os.Exit(1)
		}
		eng := mustEngine(*dbPath, *allowPrivate)
		defer eng.Close()

		mode := gocrawl.ModeAuto
		if *httpOnly {
			mode = gocrawl.ModeHTTPOnly
		}
		res, err := eng.Scrape(ctx, gocrawl.ScrapeRequest{
			URL:           fs.Arg(0),
			Mode:          mode,
			FitQuery:      *fitQuery,
			CaptureXHRTap: *xhrTap,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
		} else if *fitQuery != "" && res.FitMarkdown != "" {
			fmt.Println(res.FitMarkdown)
		} else {
			fmt.Println(res.Markdown)
		}

	case "crawl":
		fs := flag.NewFlagSet("crawl", flag.ExitOnError)
		dbPath := fs.String("db", "gocrawl.db", "SQLite WAL cache database path")
		maxPages := fs.Int("max-pages", 15, "Maximum pages to crawl")
		maxDepth := fs.Int("max-depth", 2, "Maximum link depth")
		query := fs.String("query", "", "Optional BestFirst link-scoring & Fit Markdown query")
		allowPrivate := fs.Bool("allow-private", false, "Allow loopback/RFC1918 local enclave addresses")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 {
			fmt.Fprintln(os.Stderr, "usage: gocrawl crawl [flags] <seed-url>")
			os.Exit(1)
		}
		eng := mustEngine(*dbPath, *allowPrivate)
		defer eng.Close()

		strat := gocrawl.StrategyBFS
		if *query != "" {
			strat = gocrawl.StrategyBestFirst
		}
		enc := json.NewEncoder(os.Stdout)
		for res, err := range eng.CrawlStream(ctx, gocrawl.CrawlRequest{
			Seeds:      fs.Args(),
			Strategy:   strat,
			MaxDepth:   *maxDepth,
			MaxPages:   *maxPages,
			ScoreQuery: *query,
		}) {
			if err != nil {
				fmt.Fprintf(os.Stderr, "warn: %v\n", err)
				continue
			}
			_ = enc.Encode(res)
		}

	case "extract":
		fs := flag.NewFlagSet("extract", flag.ExitOnError)
		dbPath := fs.String("db", "gocrawl.db", "SQLite WAL cache database path")
		schemaStr := fs.String("schema", "", "JSON Schema string or @file.json path")
		allowPrivate := fs.Bool("allow-private", false, "Allow loopback/RFC1918 local enclave addresses")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 || *schemaStr == "" {
			fmt.Fprintln(os.Stderr, "usage: gocrawl extract -schema '<json-schema>|@schema.json' <url>")
			os.Exit(1)
		}
		rawSchema := []byte(*schemaStr)
		if strings.HasPrefix(*schemaStr, "@") {
			b, err := os.ReadFile(strings.TrimPrefix(*schemaStr, "@"))
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to read schema file: %v\n", err)
				os.Exit(1)
			}
			rawSchema = b
		}
		eng := mustEngine(*dbPath, *allowPrivate)
		defer eng.Close()

		res, err := eng.Scrape(ctx, gocrawl.ScrapeRequest{
			URL:           fs.Arg(0),
			ExtractSchema: rawSchema,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(res.ExtractedJSON))

	case "diff":
		fs := flag.NewFlagSet("diff", flag.ExitOnError)
		dbPath := fs.String("db", "gocrawl.db", "SQLite WAL cache database path")
		allowPrivate := fs.Bool("allow-private", false, "Allow loopback/RFC1918 local enclave addresses")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 {
			fmt.Fprintln(os.Stderr, "usage: gocrawl diff [flags] <url>")
			os.Exit(1)
		}
		eng := mustEngine(*dbPath, *allowPrivate)
		defer eng.Close()

		res, err := eng.Scrape(ctx, gocrawl.ScrapeRequest{URL: fs.Arg(0), BypassCache: true})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res.Diff)

	case "daemon":
		fs := flag.NewFlagSet("daemon", flag.ExitOnError)
		dbPath := fs.String("db", "gocrawl.db", "SQLite WAL cache database path")
		listen := fs.String("listen", "127.0.0.1:8787", "Listen address (TCP host:port or unix:///path/to.sock)")
		allowPrivate := fs.Bool("allow-private", false, "Allow loopback/RFC1918 local enclave addresses")
		_ = fs.Parse(os.Args[2:])
		eng := mustEngine(*dbPath, *allowPrivate)
		defer eng.Close()

		fmt.Fprintf(os.Stderr, "gocrawl daemon listening on %s\n", *listen)
		if err := server.ListenAndServeDaemon(ctx, *listen, eng); err != nil {
			fmt.Fprintf(os.Stderr, "daemon error: %v\n", err)
			os.Exit(1)
		}

	case "mcp":
		fs := flag.NewFlagSet("mcp", flag.ExitOnError)
		dbPath := fs.String("db", "gocrawl.db", "SQLite WAL cache database path")
		allowPrivate := fs.Bool("allow-private", false, "Allow loopback/RFC1918 local enclave addresses")
		_ = fs.Parse(os.Args[2:])
		eng := mustEngine(*dbPath, *allowPrivate)
		defer eng.Close()

		if err := server.RunMCPStdio(ctx, eng); err != nil {
			fmt.Fprintf(os.Stderr, "mcp error: %v\n", err)
			os.Exit(1)
		}

	default:
		usage()
		os.Exit(1)
	}
}

func mustEngine(dbPath string, allowPrivate bool) *gocrawl.Engine {
	opts := []gocrawl.Option{gocrawl.WithDBPath(dbPath)}
	if allowPrivate {
		opts = append(opts, gocrawl.WithPrivateNetworksAllowed())
	}
	eng, err := gocrawl.NewEngine(opts...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to init gocrawl engine: %v\n", err)
		os.Exit(1)
	}
	return eng
}

func usage() {
	fmt.Fprintln(os.Stderr, `gocrawl — High-Performance Pure-Go AI Web Crawler & Extractor

Commands:
  gocrawl scrape  [-fit query] [-http-only] [-xhr-tap] [-json] <url>
  gocrawl crawl   [-max-pages 15] [-max-depth 2] [-query q] <seed-url>
  gocrawl extract -schema '<json-schema>|@file.json' <url>
  gocrawl diff    <url>
  gocrawl daemon  [-listen 127.0.0.1:8787 | unix:///tmp/gocrawl.sock]
  gocrawl mcp     [-db gocrawl.db]`)
}
