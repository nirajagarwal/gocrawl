package acquire

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nirajagarwal/gocrawl/internal/scheduler"
	"github.com/nirajagarwal/gocrawl/internal/security"
	"github.com/nirajagarwal/gocrawl/internal/store"
	"github.com/nirajagarwal/gocrawl/internal/model"
)

const maxResponseBytes = 16 * 1024 * 1024 // 16 MB cap per response

// RawCapture holds the acquired representation from Tier 0, 1, 2, or 3 before Markdown compilation.
type RawCapture struct {
	FinalURL      string
	StatusCode    int
	NotModified   bool
	Tier          model.Tier
	ContentType   string
	ETag          string
	ContentSignal string
	Body          []byte
	HydrationJSON []json.RawMessage
	TappedXHRJSON []json.RawMessage
}

// Router orchestrates adaptive escalation across Tier 0 (Edge Markdown / 304), Tier 1 (uTLS HTTP/2 + Hydration),
// Tier 2 (Lightpanda), and Tier 3 (Resource-Blocked Chromium + XHR Tap), caching winning tiers per origin.
type Router struct {
	httpClient *http.Client
	browser    *BrowserPool
	dispatcher *scheduler.ThreeBudgetDispatcher
	store      *store.Store
	userAgent  string
}

func NewRouter(
	dialer *security.SafeDialer,
	dispatcher *scheduler.ThreeBudgetDispatcher,
	st *store.Store,
	browserCfg model.BrowserPoolConfig,
	socketPermits int,
	timeout time.Duration,
	userAgent string,
) *Router {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &Router{
		httpClient: &http.Client{
			Transport: NewStealthTransport(dialer, socketPermits),
			Timeout:   timeout,
		},
		browser:    NewBrowserPool(browserCfg, userAgent),
		dispatcher: dispatcher,
		store:      st,
		userAgent:  userAgent,
	}
}

func originRouteKey(u *url.URL) string {
	seg := ""
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) > 0 {
		seg = parts[0]
	}
	return strings.ToLower(u.Host) + "/" + seg
}

func (r *Router) Fetch(
	ctx context.Context,
	targetURL string,
	prevETag string,
	mode model.FetchMode,
	captureXHR bool,
) (*RawCapture, error) {
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	host := strings.ToLower(parsed.Hostname())
	routeKey := originRouteKey(parsed)

	if mode == model.ModeJSRequired {
		return r.fetchViaBrowser(ctx, host, targetURL, captureXHR)
	}

	// Check learned origin cache (95% exploit cached JS tier if previously needed, 5% re-probe HTTP)
	if mode == model.ModeAuto && r.store != nil {
		if learned, ok := r.store.GetOriginTier(routeKey); ok && learned >= model.Tier2Lightpanda {
			if rand.IntN(20) != 0 { // 95% jump straight to JS engine
				if capRes, bErr := r.fetchViaBrowser(ctx, host, targetURL, captureXHR); bErr == nil {
					return capRes, nil
				}
			}
		}
	}

	// Attempt Tier 0 / Tier 1 single HTTP request with Accept: text/markdown content negotiation!
	releaseSock, err := r.dispatcher.Acquire(ctx, scheduler.BudgetSocket, host)
	if err != nil {
		return nil, err
	}

	t0 := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		releaseSock(0, 0)
		return nil, err
	}
	req.Header.Set("User-Agent", r.userAgent)
	req.Header.Set("Accept", "text/markdown, text/html;q=0.9, application/xhtml+xml;q=0.8, */*;q=0.5")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Sec-Ch-Ua", `"Chromium";v="136", "Google Chrome";v="136"`)
	req.Header.Set("Sec-Ch-Ua-Platform", `"macOS"`)
	if prevETag != "" {
		req.Header.Set("If-None-Match", prevETag)
	}

	resp, httpErr := r.httpClient.Do(req)
	ttfbMs := float64(time.Since(t0).Microseconds()) / 1000.0
	if httpErr != nil {
		releaseSock(ttfbMs, 0)
		return nil, httpErr
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	resp.Body.Close()
	releaseSock(ttfbMs, resp.StatusCode)
	if readErr != nil {
		return nil, readErr
	}

	if resp.StatusCode == http.StatusNotModified {
		return &RawCapture{
			FinalURL:    resp.Request.URL.String(),
			StatusCode:  http.StatusNotModified,
			NotModified: true,
			Tier:        model.TierCache304,
			ETag:        prevETag,
		}, nil
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	etag := resp.Header.Get("ETag")
	sig := resp.Header.Get("Content-Signal")
	finalURL := resp.Request.URL.String()

	// Tier 0 Hit: Native Edge Markdown (e.g., Cloudflare Markdown for Agents)
	if resp.StatusCode == http.StatusOK && strings.Contains(ct, "text/markdown") {
		if r.store != nil {
			r.store.SetOriginTier(routeKey, model.Tier0EdgeMD)
		}
		return &RawCapture{
			FinalURL:      finalURL,
			StatusCode:    resp.StatusCode,
			Tier:          model.Tier0EdgeMD,
			ContentType:   "text/markdown",
			ETag:          etag,
			ContentSignal: sig,
			Body:          body,
		}, nil
	}

	// Inspect HTML for hydration payloads & SPA shell detection
	hydration, needsJS := SniffHydrationAndAssess(body)
	antiBotChallenge := resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusServiceUnavailable

	if mode == model.ModeAuto && (needsJS || antiBotChallenge) {
		if capBrowser, bErr := r.fetchViaBrowser(ctx, host, targetURL, captureXHR); bErr == nil {
			if r.store != nil {
				r.store.SetOriginTier(routeKey, capBrowser.Tier)
			}
			return capBrowser, nil
		}
	}

	if r.store != nil && resp.StatusCode == http.StatusOK {
		r.store.SetOriginTier(routeKey, model.Tier1StealthHTTP)
	}
	return &RawCapture{
		FinalURL:      finalURL,
		StatusCode:    resp.StatusCode,
		Tier:          model.Tier1StealthHTTP,
		ContentType:   ct,
		ETag:          etag,
		ContentSignal: sig,
		Body:          body,
		HydrationJSON: hydration,
	}, nil
}

func (r *Router) fetchViaBrowser(ctx context.Context, host, targetURL string, captureXHR bool) (*RawCapture, error) {
	releaseBrowser, err := r.dispatcher.Acquire(ctx, scheduler.BudgetBrowser, host)
	if err != nil {
		return nil, err
	}
	t0 := time.Now()
	capRes, bErr := r.browser.Render(ctx, targetURL, captureXHR)
	dtMs := float64(time.Since(t0).Microseconds()) / 1000.0
	status := 0
	if capRes != nil {
		status = capRes.StatusCode
	}
	releaseBrowser(dtMs, status)
	if bErr != nil {
		return nil, fmt.Errorf("browser tier failed: %w", bErr)
	}
	return capRes, nil
}

func (r *Router) Close() {
	r.browser.Close()
}
