package acquire

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"

	"github.com/nirajagarwal/gocrawl/internal/model"
)

const computedVisibilityJS = `() => {
	if (!document.body) return "";
	const clone = document.body.cloneNode(true);
	const origEls = Array.from(document.body.querySelectorAll('*'));
	const cloneEls = Array.from(clone.querySelectorAll('*'));
	for (let i = origEls.length - 1; i >= 0; i--) {
		const el = origEls[i];
		const cel = cloneEls[i];
		if (!cel || !cel.parentNode) continue;
		const tag = el.tagName.toLowerCase();
		if (['script','style','svg','noscript','nav','footer','aside','template'].includes(tag)
			|| el.hidden || el.getAttribute('aria-hidden') === 'true'
			|| el.classList.contains('line-number') || el.classList.contains('cookie-modal')) {
			cel.remove();
			continue;
		}
		const cs = window.getComputedStyle(el);
		if (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) === 0 || parseFloat(cs.fontSize) === 0) {
			cel.remove();
		}
	}
	return '<!DOCTYPE html><html><head><title>' + document.title + '</title></head><body>' + clone.innerHTML + '</body></html>';
}`

const waitDOMQuiescentJS = `() => new Promise((resolve) => {
	let timer = setTimeout(resolve, 120);
	const obs = new MutationObserver(() => {
		clearTimeout(timer);
		timer = setTimeout(() => { obs.disconnect(); resolve(); }, 80);
	});
	if (document.body) {
		obs.observe(document.body, { childList: true, subtree: true, characterData: true });
	}
	setTimeout(() => { obs.disconnect(); resolve(); }, 1800);
})`

// BrowserPool manages lazy-initialized CDP connections to Lightpanda (Tier 2) and
// resource-blocked Headless Chromium (Tier 3) with reusable tab pooling and XHR JSON tapping.
type BrowserPool struct {
	cfg            model.BrowserPoolConfig
	userAgent      string
	mu             sync.Mutex
	lightBrowser   *rod.Browser
	chromeBrowser  *rod.Browser
	chromeLauncher *launcher.Launcher
	chromePool     rod.Pool[rod.Page]
}

func NewBrowserPool(cfg model.BrowserPoolConfig, userAgent string) *BrowserPool {
	maxTabs := cfg.MaxBrowserTabs
	if maxTabs <= 0 {
		maxTabs = 4
	}
	return &BrowserPool{
		cfg:        cfg,
		userAgent:  userAgent,
		chromePool: rod.NewPagePool(maxTabs),
	}
}

func discoverChromiumBinary(configured string) string {
	if configured != "" {
		if _, err := os.Stat(configured); err == nil {
			return configured
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		patterns := []string{
			filepath.Join(home, "Library/Caches/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell"),
			filepath.Join(home, ".cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell"),
			filepath.Join(home, "Library/Caches/ms-playwright/chromium-*/*/Chromium.app/Contents/MacOS/Chromium"),
		}
		for _, pat := range patterns {
			if matches, _ := filepath.Glob(pat); len(matches) > 0 {
				return matches[len(matches)-1]
			}
		}
	}
	if p, ok := launcher.LookPath(); ok {
		return p
	}
	return ""
}

func (bp *BrowserPool) ensureLightpanda() (*rod.Browser, error) {
	if bp.cfg.LightpandaCDPURL == "" {
		return nil, errors.New("lightpanda CDP URL not configured")
	}
	bp.mu.Lock()
	defer bp.mu.Unlock()
	if bp.lightBrowser != nil {
		return bp.lightBrowser, nil
	}
	b := rod.New().ControlURL(bp.cfg.LightpandaCDPURL)
	if err := b.Connect(); err != nil {
		return nil, err
	}
	bp.lightBrowser = b
	return b, nil
}

func (bp *BrowserPool) ensureChromium() (*rod.Browser, error) {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	if bp.chromeBrowser != nil {
		return bp.chromeBrowser, nil
	}
	bin := discoverChromiumBinary(bp.cfg.ChromiumBinPath)
	if bin == "" {
		return nil, errors.New("no local chromium or chrome-headless-shell binary found")
	}

	l := launcher.New().
		Bin(bin).
		Headless(true).
		Set("disable-gpu").
		Set("disable-extensions").
		Set("no-first-run").
		Set("renderer-process-limit", "4")

	wsURL, err := l.Launch()
	if err != nil {
		return nil, err
	}
	b := rod.New().ControlURL(wsURL)
	if err := b.Connect(); err != nil {
		l.Cleanup()
		return nil, err
	}
	bp.chromeLauncher = l
	bp.chromeBrowser = b
	return b, nil
}

// Render captures visibility-pruned DOM HTML and optional XHR JSON payloads via Tier 2 (Lightpanda) or Tier 3 (Chromium).
func (bp *BrowserPool) Render(ctx context.Context, targetURL string, captureXHR bool) (*RawCapture, error) {
	if !bp.cfg.EnableBrowser {
		return nil, errors.New("browser pool disabled in config")
	}

	// Prefer Tier 2 Lightpanda if configured
	if bp.cfg.LightpandaCDPURL != "" {
		if b, err := bp.ensureLightpanda(); err == nil {
			if capRes, rErr := bp.renderOnBrowser(ctx, b, nil, targetURL, model.Tier2Lightpanda, captureXHR); rErr == nil {
				return capRes, nil
			}
		}
	}

	b, err := bp.ensureChromium()
	if err != nil {
		return nil, err
	}
	return bp.renderOnBrowser(ctx, b, bp.chromePool, targetURL, model.Tier3Browser, captureXHR)
}

func (bp *BrowserPool) renderOnBrowser(
	ctx context.Context,
	b *rod.Browser,
	pool rod.Pool[rod.Page],
	targetURL string,
	tier model.Tier,
	captureXHR bool,
) (*RawCapture, error) {
	createPage := func() (*rod.Page, error) {
		p, err := b.Page(proto.TargetCreateTarget{URL: "about:blank"})
		if err != nil {
			return nil, err
		}
		if bp.userAgent != "" {
			_ = p.SetUserAgent(&proto.NetworkSetUserAgentOverride{UserAgent: bp.userAgent})
		}
		if bp.cfg.BlockHeavyAssets {
			// Block heavy non-text assets natively in Chromium network layer
			_ = proto.NetworkEnable{}.Call(p)
			_ = proto.NetworkSetBlockedURLs{
				Urls: []string{"*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.avif", "*.woff", "*.woff2", "*.ttf", "*.mp4", "*.webm", "*.css"},
			}.Call(p)
		}
		return p, nil
	}

	var page *rod.Page
	var err error
	if pool != nil {
		page, err = pool.Get(createPage)
		if err != nil {
			return nil, err
		}
		defer pool.Put(page)
	} else {
		page, err = createPage()
		if err != nil {
			return nil, err
		}
		defer page.Close()
	}

	pCtx := page.Context(ctx)
	var xhrMu sync.Mutex
	var tappedJSON []json.RawMessage
	var navStatus int = 200

	// Subscribe to NetworkResponseReceived to record main status and tap XHR JSON payloads
	waitEventsCtx, cancelEvents := context.WithCancel(ctx)
	defer cancelEvents()

	go pCtx.Context(waitEventsCtx).EachEvent(func(e *proto.NetworkResponseReceived) {
		if e.Type == proto.NetworkResourceTypeDocument {
			navStatus = e.Response.Status
		}
		if !captureXHR {
			return
		}
		if e.Type == proto.NetworkResourceTypeXHR || e.Type == proto.NetworkResourceTypeFetch {
			mime := strings.ToLower(e.Response.MIMEType)
			if strings.Contains(mime, "json") {
				resBody, bErr := proto.NetworkGetResponseBody{RequestID: e.RequestID}.Call(pCtx)
				if bErr == nil && json.Valid([]byte(resBody.Body)) {
					xhrMu.Lock()
					if len(tappedJSON) < 32 {
						tappedJSON = append(tappedJSON, json.RawMessage(resBody.Body))
					}
					xhrMu.Unlock()
				}
			}
		}
	})()

	if err := pCtx.Navigate(targetURL); err != nil {
		return nil, err
	}
	_ = pCtx.WaitLoad()
	// Event-driven MutationObserver quiescence (replaces brittle multi-second networkidle waits)
	_, _ = pCtx.Timeout(2 * time.Second).Eval(waitDOMQuiescentJS)
	cancelEvents()

	var domHTML string
	if tier == model.Tier3Browser {
		if res, evalErr := pCtx.Eval(computedVisibilityJS); evalErr == nil {
			domHTML = res.Value.Str()
		}
	}
	if domHTML == "" {
		domHTML, err = pCtx.HTML()
		if err != nil {
			return nil, err
		}
	}

	info, _ := pCtx.Info()
	finalURL := targetURL
	if info != nil && info.URL != "" {
		finalURL = info.URL
	}

	xhrMu.Lock()
	capturedCopy := append([]json.RawMessage(nil), tappedJSON...)
	xhrMu.Unlock()

	return &RawCapture{
		FinalURL:      finalURL,
		StatusCode:    navStatus,
		Tier:          tier,
		ContentType:   "text/html",
		Body:          []byte(domHTML),
		TappedXHRJSON: capturedCopy,
	}, nil
}

func (bp *BrowserPool) Close() {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	if bp.chromePool != nil {
		bp.chromePool.Cleanup(func(p *rod.Page) { _ = p.Close() })
	}
	if bp.chromeBrowser != nil {
		_ = bp.chromeBrowser.Close()
		bp.chromeBrowser = nil
	}
	if bp.chromeLauncher != nil {
		bp.chromeLauncher.Cleanup()
		bp.chromeLauncher = nil
	}
	if bp.lightBrowser != nil {
		_ = bp.lightBrowser.Close()
		bp.lightBrowser = nil
	}
}
