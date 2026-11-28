package gocrawl

import (
	"context"
	"errors"
	"iter"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nirajagarwal/gocrawl/internal/acquire"
	"github.com/nirajagarwal/gocrawl/internal/extract"
	"github.com/nirajagarwal/gocrawl/internal/pipeline"
	"github.com/nirajagarwal/gocrawl/internal/scheduler"
	"github.com/nirajagarwal/gocrawl/internal/security"
	"github.com/nirajagarwal/gocrawl/internal/store"
)

// Engine is the primary gocrawl orchestrator. It is safe for concurrent use across goroutines.
type Engine struct {
	cfg        EngineConfig
	dialer     *security.SafeDialer
	dispatcher *scheduler.ThreeBudgetDispatcher
	store      *store.Store
	router     *acquire.Router
	compiler   *pipeline.Compiler
	extractor  *extract.Extractor
}

// NewEngine initializes a pure-Go gocrawl Engine with SQLite WAL storage, 3-budget pressure scheduling,
// post-DNS SSRF protection, adaptive Tier 0-3 routing, and hybrid MLX selector synthesis.
func NewEngine(opts ...Option) (*Engine, error) {
	cfg := DefaultConfig()
	for _, opt := range opts {
		opt(&cfg)
	}
	return NewEngineWithConfig(cfg)
}

func NewEngineWithConfig(cfg EngineConfig) (*Engine, error) {
	dialer, err := security.NewSafeDialer(cfg.Security)
	if err != nil {
		return nil, err
	}
	st, err := store.NewStore(cfg.DBPath, store.DefaultDictTrainThreshold)
	if err != nil {
		return nil, err
	}
	disp := scheduler.NewThreeBudgetDispatcher(cfg.SocketPermits, cfg.Browser.MaxBrowserTabs, nil)
	router := acquire.NewRouter(dialer, disp, st, cfg.Browser, cfg.SocketPermits, cfg.DefaultTimeout, cfg.UserAgent)
	comp := pipeline.NewCompiler()
	slm := extract.NewHybridMLXSupervisor(cfg.SLM)
	ext := extract.NewExtractor(st, disp, slm)

	return &Engine{
		cfg:        cfg,
		dialer:     dialer,
		dispatcher: disp,
		store:      st,
		router:     router,
		compiler:   comp,
		extractor:  ext,
	}, nil
}

// SetCustomSLMProvider overrides the default HybridMLXSupervisor (useful for testing or custom in-process routers).
func (e *Engine) SetCustomSLMProvider(provider extract.SLMProvider) {
	e.extractor.SetProvider(provider)
}

// Scrape fetches, cleans, compiles to Markdown, computes section-level Merkle diffs, and optionally extracts JSON.
func (e *Engine) Scrape(ctx context.Context, req ScrapeRequest) (*ScrapeResult, error) {
	tTotal := time.Now()
	normURL := scheduler.NormalizeURL(req.URL)
	if normURL == "" {
		return nil, errors.New("invalid http/https URL: " + req.URL)
	}
	parsedURL, err := url.Parse(normURL)
	if err != nil {
		return nil, err
	}
	domain := strings.ToLower(parsedURL.Hostname())

	if req.MaxTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.MaxTimeout)
		defer cancel()
	}

	var cached *store.CachedPage
	if !req.BypassCache {
		cached, _ = e.store.GetPage(normURL)
	}

	if req.Mode == ModeOfflineCache {
		if cached == nil {
			return nil, errors.New("offline cache miss for URL: " + normURL)
		}
		var fitMD string
		if req.FitQuery != "" {
			fitMD = pipeline.BuildFitMarkdown(cached.Sections, req.FitQuery)
		}
		return &ScrapeResult{
			URL:           req.URL,
			CanonicalURL:  normURL,
			Title:         cached.Title,
			StatusCode:    200,
			ResolvedTier:  TierCache304.String(),
			TierCode:      TierCache304,
			ContentSignal: cached.ContentSignal,
			Markdown:      cached.Markdown,
			FitMarkdown:   fitMD,
			Sections:      cached.Sections,
			Diff:          &DiffReport{Unchanged: true, TokensSaved: store.EstimateTokens(cached.Markdown)},
			Metrics: PageMetrics{
				TotalMs:        float64(time.Since(tTotal).Microseconds()) / 1000.0,
				MarkdownTokens: store.EstimateTokens(cached.Markdown),
				FitTokens:      store.EstimateTokens(fitMD),
			},
		}, nil
	}

	prevETag := ""
	if cached != nil && !req.BypassCache {
		prevETag = cached.ETag
	}

	tFetch := time.Now()
	rawCap, err := e.router.Fetch(ctx, normURL, prevETag, req.Mode, req.CaptureXHRTap)
	if err != nil {
		return nil, err
	}
	fetchMs := float64(time.Since(tFetch).Microseconds()) / 1000.0

	// 304 Not Modified fast path: zero HTML/Markdown parse CPU!
	if rawCap.NotModified && cached != nil {
		var fitMD string
		if req.FitQuery != "" {
			fitMD = pipeline.BuildFitMarkdown(cached.Sections, req.FitQuery)
		}
		mdToks := store.EstimateTokens(cached.Markdown)
		return &ScrapeResult{
			URL:           req.URL,
			CanonicalURL:  normURL,
			Title:         cached.Title,
			StatusCode:    200,
			ResolvedTier:  TierCache304.String(),
			TierCode:      TierCache304,
			ContentSignal: cached.ContentSignal,
			Markdown:      cached.Markdown,
			FitMarkdown:   fitMD,
			Sections:      cached.Sections,
			Diff:          &DiffReport{Unchanged: true, TokensSaved: mdToks},
			Metrics: PageMetrics{
				FetchMs:        fetchMs,
				TotalMs:        float64(time.Since(tTotal).Microseconds()) / 1000.0,
				MarkdownTokens: mdToks,
				FitTokens:      store.EstimateTokens(fitMD),
			},
		}, nil
	}

	tComp := time.Now()
	compiled, err := e.compiler.Compile(pipeline.CompileInput{
		URL:         rawCap.FinalURL,
		Domain:      domain,
		ContentType: rawCap.ContentType,
		Body:        rawCap.Body,
		FitQuery:    req.FitQuery,
	})
	if err != nil {
		return nil, err
	}
	compMs := float64(time.Since(tComp).Microseconds()) / 1000.0

	sections, diffReport, _ := e.store.UpsertAndDiff(
		normURL, domain, compiled.Title, rawCap.ETag, rawCap.ContentSignal, compiled.Markdown,
	)

	res := &ScrapeResult{
		URL:               req.URL,
		CanonicalURL:      rawCap.FinalURL,
		Title:             compiled.Title,
		StatusCode:        rawCap.StatusCode,
		ResolvedTier:      rawCap.Tier.String(),
		TierCode:          rawCap.Tier,
		ContentSignal:     rawCap.ContentSignal,
		Markdown:          compiled.Markdown,
		FitMarkdown:       compiled.FitMarkdown,
		Sections:          sections,
		HydrationPayloads: rawCap.HydrationJSON,
		TappedXHRJSON:     rawCap.TappedXHRJSON,
		Diff:              diffReport,
		Links:             compiled.Links,
		Metrics: PageMetrics{
			FetchMs:        fetchMs,
			CompileMs:      compMs,
			RawBytes:       len(rawCap.Body),
			MarkdownTokens: store.EstimateTokens(compiled.Markdown),
			FitTokens:      store.EstimateTokens(compiled.FitMarkdown),
		},
	}

	if len(req.ExtractSchema) > 0 {
		tExt := time.Now()
		extOut, extErr := e.extractor.Extract(ctx, domain, compiled.CleanMainHTML, compiled.Markdown, req.ExtractSchema)
		res.Metrics.ExtractMs = float64(time.Since(tExt).Microseconds()) / 1000.0
		if extErr == nil && extOut != nil {
			res.ExtractedJSON = extOut.JSON
			res.Metrics.SLMInvoked = extOut.SLMInvoked
			res.Metrics.SelectorCacheHit = extOut.CacheHit
		} else if extErr != nil {
			return res, extErr
		}
	}

	res.Metrics.TotalMs = float64(time.Since(tTotal).Microseconds()) / 1000.0
	return res, nil
}

// CrawlStream executes a bounded concurrent deep crawl (BFS, DFS, or BestFirst) and yields results incrementally.
func (e *Engine) CrawlStream(ctx context.Context, req CrawlRequest) iter.Seq2[*ScrapeResult, error] {
	return func(yield func(*ScrapeResult, error) bool) {
		maxPages := req.MaxPages
		if maxPages <= 0 {
			maxPages = 25
		}
		maxDepth := req.MaxDepth
		if maxDepth < 0 {
			maxDepth = 0
		}

		frontier := scheduler.NewFrontier(req.Strategy, req.ScoreQuery)
		seedHosts := make(map[string]bool)
		for _, s := range req.Seeds {
			if frontier.Push(s, "", 0) {
				if u, err := url.Parse(scheduler.NormalizeURL(s)); err == nil {
					seedHosts[strings.ToLower(u.Hostname())] = true
				}
			}
		}

		type itemResult struct {
			item *scheduler.FrontierItem
			res  *ScrapeResult
			err  error
		}

		workers := 8
		if maxPages < workers {
			workers = maxPages
		}
		inFlight := 0
		emitted := 0
		resCh := make(chan itemResult, workers*2)
		crawlCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		var wg sync.WaitGroup
		launchNext := func() {
			for inFlight < workers && (emitted+inFlight) < maxPages {
				it, ok := frontier.Pop()
				if !ok {
					break
				}
				inFlight++
				wg.Add(1)
				go func(target *scheduler.FrontierItem) {
					defer wg.Done()
					pageReq := req.PerPage
					pageReq.URL = target.URL
					if pageReq.FitQuery == "" && req.ScoreQuery != "" {
						pageReq.FitQuery = req.ScoreQuery
					}
					r, err := e.Scrape(crawlCtx, pageReq)
					select {
					case resCh <- itemResult{item: target, res: r, err: err}:
					case <-crawlCtx.Done():
					}
				}(it)
			}
		}

		launchNext()
		for inFlight > 0 {
			select {
			case <-crawlCtx.Done():
				wg.Wait()
				return
			case out := <-resCh:
				inFlight--
				emitted++
				if out.res != nil && out.item.Depth < maxDepth {
					for _, lnk := range out.res.Links {
						if !req.AllowExternal {
							u, pErr := url.Parse(lnk.URL)
							if pErr != nil || !seedHosts[strings.ToLower(u.Hostname())] {
								continue
							}
						}
						frontier.Push(lnk.URL, lnk.AnchorText, out.item.Depth+1)
					}
				}
				if !yield(out.res, out.err) {
					cancel()
					wg.Wait()
					return
				}
				if emitted >= maxPages {
					cancel()
					wg.Wait()
					return
				}
				launchNext()
			}
		}
		wg.Wait()
	}
}

// MapURLs rapidly discovers links from a seed page without deep rendering.
func (e *Engine) MapURLs(ctx context.Context, seedURL string, maxURLs int) ([]DiscoveredLink, error) {
	res, err := e.Scrape(ctx, ScrapeRequest{URL: seedURL, Mode: ModeHTTPOnly})
	if err != nil {
		return nil, err
	}
	if maxURLs > 0 && len(res.Links) > maxURLs {
		return res.Links[:maxURLs], nil
	}
	return res.Links, nil
}

func (e *Engine) Close() error {
	e.router.Close()
	e.extractor.Close()
	e.dispatcher.Close()
	return e.store.CheckpointAndClose()
}
