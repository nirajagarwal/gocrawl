package gocrawl

import (
	"time"

	"github.com/nirajagarwal/gocrawl/internal/model"
)

type (
	SecurityPolicy    = model.SecurityPolicy
	SLMConfig         = model.SLMConfig
	BrowserPoolConfig = model.BrowserPoolConfig
	EngineConfig      = model.EngineConfig
)

// DefaultConfig returns production defaults tuned for a 16 GB Apple Silicon system.
func DefaultConfig() EngineConfig {
	return EngineConfig{
		DBPath:         "gocrawl.db",
		SocketPermits:  64,
		DefaultTimeout: 20 * time.Second,
		UserAgent:      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
		RespectRobots:  false,
		Security: SecurityPolicy{
			BlockPrivateNetworks: true,
		},
		Browser: BrowserPoolConfig{
			EnableBrowser:    true,
			MaxBrowserTabs:   4,
			BlockHeavyAssets: true,
		},
		SLM: SLMConfig{
			Enabled:        true,
			EndpointURL:    "http://127.0.0.1:8080/v1",
			ModelID:        "mlx-community/Qwen2.5-Coder-7B-Instruct-4bit",
			AllowLazySpawn: true,
			IdleTTL:        45 * time.Second,
		},
	}
}

type Option func(*EngineConfig)

func WithDBPath(path string) Option {
	return func(c *EngineConfig) { c.DBPath = path }
}

func WithEnclaveCIDRs(cidrs ...string) Option {
	return func(c *EngineConfig) { c.Security.AllowedEnclaveCIDRs = append(c.Security.AllowedEnclaveCIDRs, cidrs...) }
}

func WithPrivateNetworksAllowed() Option {
	return func(c *EngineConfig) { c.Security.BlockPrivateNetworks = false }
}

func WithBrowserDisabled() Option {
	return func(c *EngineConfig) { c.Browser.EnableBrowser = false }
}
