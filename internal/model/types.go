package model

import (
	"encoding/json"
	"time"
)

type Tier uint8

const (
	TierCache304 Tier = iota
	Tier0EdgeMD
	Tier1StealthHTTP
	Tier2Lightpanda
	Tier3Browser
)

func (t Tier) String() string {
	switch t {
	case TierCache304:
		return "tier_cache_304"
	case Tier0EdgeMD:
		return "tier0_edge_markdown"
	case Tier1StealthHTTP:
		return "tier1_stealth_http"
	case Tier2Lightpanda:
		return "tier2_lightpanda"
	case Tier3Browser:
		return "tier3_browser"
	default:
		return "unknown"
	}
}

type FetchMode uint8

const (
	ModeAuto FetchMode = iota
	ModeHTTPOnly
	ModeJSRequired
	ModeOfflineCache
)

type CrawlStrategy uint8

const (
	StrategyBFS CrawlStrategy = iota
	StrategyDFS
	StrategyBestFirst
)

type ScrapeRequest struct {
	URL           string          `json:"url"`
	Mode          FetchMode       `json:"mode,omitempty"`
	FitQuery      string          `json:"fit_query,omitempty"`
	ExtractSchema json.RawMessage `json:"extract_schema,omitempty"`
	BypassCache   bool            `json:"bypass_cache,omitempty"`
	CaptureXHRTap bool            `json:"capture_xhr_tap,omitempty"`
	MaxTimeout    time.Duration   `json:"max_timeout,omitempty"`
}

type CrawlRequest struct {
	Seeds         []string      `json:"seeds"`
	Strategy      CrawlStrategy `json:"strategy,omitempty"`
	MaxDepth      int           `json:"max_depth"`
	MaxPages      int           `json:"max_pages"`
	AllowExternal bool          `json:"allow_external,omitempty"`
	ScoreQuery    string        `json:"score_query,omitempty"`
	PerPage       ScrapeRequest `json:"per_page,omitempty"`
}

type Section struct {
	HeadingPath []string `json:"heading_path"`
	Markdown    string   `json:"markdown"`
	Digest8     uint64   `json:"digest8"`
	TokenCount  int      `json:"token_count"`
}

type DiffReport struct {
	Unchanged       bool      `json:"unchanged"`
	AddedOrModified []Section `json:"added_or_modified,omitempty"`
	RemovedDigests  []uint64  `json:"removed_digests,omitempty"`
	TokensSaved     int       `json:"tokens_saved"`
}

type DiscoveredLink struct {
	URL        string  `json:"url"`
	AnchorText string  `json:"anchor_text,omitempty"`
	Internal   bool    `json:"internal"`
	Score      float64 `json:"score,omitempty"`
}

type PageMetrics struct {
	FetchMs          float64 `json:"fetch_ms"`
	CompileMs        float64 `json:"compile_ms"`
	ExtractMs        float64 `json:"extract_ms,omitempty"`
	TotalMs          float64 `json:"total_ms"`
	RawBytes         int     `json:"raw_bytes"`
	MarkdownTokens   int     `json:"markdown_tokens"`
	FitTokens        int     `json:"fit_tokens,omitempty"`
	SLMInvoked       bool    `json:"slm_invoked,omitempty"`
	SelectorCacheHit bool    `json:"selector_cache_hit,omitempty"`
}

type ScrapeResult struct {
	URL               string            `json:"url"`
	CanonicalURL      string            `json:"canonical_url"`
	Title             string            `json:"title,omitempty"`
	StatusCode        int               `json:"status_code"`
	ResolvedTier      string            `json:"resolved_tier"`
	TierCode          Tier              `json:"tier_code"`
	ContentSignal     string            `json:"content_signal,omitempty"`
	Markdown          string            `json:"markdown"`
	FitMarkdown       string            `json:"fit_markdown,omitempty"`
	Sections          []Section         `json:"sections,omitempty"`
	HydrationPayloads []json.RawMessage `json:"hydration_payloads,omitempty"`
	TappedXHRJSON     []json.RawMessage `json:"tapped_xhr_json,omitempty"`
	ExtractedJSON     json.RawMessage   `json:"extracted_json,omitempty"`
	Diff              *DiffReport       `json:"diff,omitempty"`
	Links             []DiscoveredLink  `json:"links,omitempty"`
	Metrics           PageMetrics       `json:"metrics"`
}

type SecurityPolicy struct {
	BlockPrivateNetworks bool     `json:"block_private_networks"`
	AllowedEnclaveCIDRs  []string `json:"allowed_enclave_cidrs,omitempty"`
	AllowedHosts         []string `json:"allowed_hosts,omitempty"`
	OfflineEnclaveOnly   bool     `json:"offline_enclave_only,omitempty"`
}

type SLMConfig struct {
	Enabled        bool          `json:"enabled"`
	EndpointURL    string        `json:"endpoint_url"`
	ModelID        string        `json:"model_id"`
	AllowLazySpawn bool          `json:"allow_lazy_spawn"`
	PythonBin      string        `json:"python_bin"`
	IdleTTL        time.Duration `json:"idle_ttl"`
}

type BrowserPoolConfig struct {
	EnableBrowser    bool   `json:"enable_browser"`
	LightpandaCDPURL string `json:"lightpanda_cdp_url,omitempty"`
	ChromiumBinPath  string `json:"chromium_bin_path,omitempty"`
	MaxBrowserTabs   int    `json:"max_browser_tabs"`
	BlockHeavyAssets bool   `json:"block_heavy_assets"`
}

type EngineConfig struct {
	DBPath         string            `json:"db_path"`
	SocketPermits  int               `json:"socket_permits"`
	DefaultTimeout time.Duration     `json:"default_timeout"`
	UserAgent      string            `json:"user_agent"`
	RespectRobots  bool              `json:"respect_robots"`
	Security       SecurityPolicy    `json:"security"`
	Browser        BrowserPoolConfig `json:"browser"`
	SLM            SLMConfig         `json:"slm"`
}
