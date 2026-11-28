package gocrawl

import "github.com/nirajagarwal/gocrawl/internal/model"

type (
	Tier           = model.Tier
	FetchMode      = model.FetchMode
	CrawlStrategy  = model.CrawlStrategy
	ScrapeRequest  = model.ScrapeRequest
	CrawlRequest   = model.CrawlRequest
	Section        = model.Section
	DiffReport     = model.DiffReport
	DiscoveredLink = model.DiscoveredLink
	PageMetrics    = model.PageMetrics
	ScrapeResult   = model.ScrapeResult
)

const (
	TierCache304     = model.TierCache304
	Tier0EdgeMD      = model.Tier0EdgeMD
	Tier1StealthHTTP = model.Tier1StealthHTTP
	Tier2Lightpanda  = model.Tier2Lightpanda
	Tier3Browser     = model.Tier3Browser

	ModeAuto         = model.ModeAuto
	ModeHTTPOnly     = model.ModeHTTPOnly
	ModeJSRequired   = model.ModeJSRequired
	ModeOfflineCache = model.ModeOfflineCache

	StrategyBFS       = model.StrategyBFS
	StrategyDFS       = model.StrategyDFS
	StrategyBestFirst = model.StrategyBestFirst
)
