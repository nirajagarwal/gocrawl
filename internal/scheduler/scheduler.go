package scheduler

import (
	"container/heap"
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nirajagarwal/gocrawl/internal/model"
)

type PressureLevel uint8

const (
	PressureNormal   PressureLevel = 1
	PressureWarn     PressureLevel = 2
	PressureCritical PressureLevel = 4
)

type PressureMonitor interface {
	Current() (level PressureLevel, swapPageoutsDelta uint64)
	Close()
}

type ResourceKind uint8

const (
	BudgetSocket ResourceKind = iota
	BudgetBrowser
	BudgetSLM
)

type hostPace struct {
	ewmaMs    float64
	nextAllow time.Time
	backoff   time.Duration
}

// ThreeBudgetDispatcher separates cheap HTTP socket permits from heavy Browser tabs and single-flight SLM calls.
type ThreeBudgetDispatcher struct {
	monitor       PressureMonitor
	socketSem     chan struct{}
	browserSem    chan struct{}
	slmSem        chan struct{}
	mu            sync.Mutex
	hostPacers    map[string]*hostPace
}

func NewThreeBudgetDispatcher(socketPermits, browserTabs int, monitor PressureMonitor) *ThreeBudgetDispatcher {
	if socketPermits <= 0 {
		socketPermits = 64
	}
	if browserTabs <= 0 {
		browserTabs = 4
	}
	if monitor == nil {
		monitor = NewOSPressureMonitor()
	}
	return &ThreeBudgetDispatcher{
		monitor:    monitor,
		socketSem:  make(chan struct{}, socketPermits),
		browserSem: make(chan struct{}, browserTabs),
		slmSem:     make(chan struct{}, 1),
		hostPacers: make(map[string]*hostPace),
	}
}

func (d *ThreeBudgetDispatcher) waitForHostPace(ctx context.Context, host string) error {
	if host == "" {
		return nil
	}
	d.mu.Lock()
	hp, ok := d.hostPacers[host]
	var delay time.Duration
	if ok && time.Now().Before(hp.nextAllow) {
		delay = time.Until(hp.nextAllow)
	}
	d.mu.Unlock()
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (d *ThreeBudgetDispatcher) recordHostOutcome(host string, ttfbMs float64, status int) {
	if host == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	hp, ok := d.hostPacers[host]
	if !ok {
		hp = &hostPace{ewmaMs: ttfbMs}
		d.hostPacers[host] = hp
	} else if ttfbMs > 0 {
		hp.ewmaMs = 0.8*hp.ewmaMs + 0.2*ttfbMs
	}

	if status == 429 || status == 503 {
		if hp.backoff == 0 {
			hp.backoff = 250 * time.Millisecond
		} else if hp.backoff < 5*time.Second {
			hp.backoff *= 2
		}
		hp.nextAllow = time.Now().Add(hp.backoff)
	} else if status >= 200 && status < 400 {
		hp.backoff /= 2
		if hp.backoff < 20*time.Millisecond {
			hp.backoff = 0
		}
	}
}

func (d *ThreeBudgetDispatcher) Acquire(ctx context.Context, kind ResourceKind, host string) (func(float64, int), error) {
	if err := d.waitForHostPace(ctx, host); err != nil {
		return nil, err
	}

	var sem chan struct{}
	switch kind {
	case BudgetSocket:
		// HTTP sockets never pause for browser memory warnings!
		sem = d.socketSem
	case BudgetBrowser:
		lvl, pageouts := d.monitor.Current()
		if lvl >= PressureCritical || pageouts > 20 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(120 * time.Millisecond):
			}
		} else if lvl >= PressureWarn || pageouts > 5 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(35 * time.Millisecond):
			}
		}
		sem = d.browserSem
	case BudgetSLM:
		lvl, _ := d.monitor.Current()
		if lvl >= PressureCritical {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		sem = d.slmSem
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case sem <- struct{}{}:
		var once sync.Once
		return func(ttfbMs float64, status int) {
			once.Do(func() {
				<-sem
				d.recordHostOutcome(host, ttfbMs, status)
			})
		}, nil
	}
}

func (d *ThreeBudgetDispatcher) Pressure() (PressureLevel, uint64) {
	return d.monitor.Current()
}

func (d *ThreeBudgetDispatcher) Close() {
	d.monitor.Close()
}

// FrontierItem represents a queued URL in a deep crawl.
type FrontierItem struct {
	URL      string
	Depth    int
	Priority float64
	Seq      uint64
	index    int
}

type frontierHeap struct {
	items    []*FrontierItem
	strategy model.CrawlStrategy
}

func (h frontierHeap) Len() int { return len(h.items) }
func (h frontierHeap) Less(i, j int) bool {
	a, b := h.items[i], h.items[j]
	switch h.strategy {
	case model.StrategyDFS:
		if a.Depth != b.Depth {
			return a.Depth > b.Depth
		}
		return a.Seq < b.Seq
	case model.StrategyBestFirst:
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		if a.Depth != b.Depth {
			return a.Depth < b.Depth
		}
		return a.Seq < b.Seq
	default: // BFS
		if a.Depth != b.Depth {
			return a.Depth < b.Depth
		}
		return a.Seq < b.Seq
	}
}
func (h frontierHeap) Swap(i, j int) {
	h.items[i], h.items[j] = h.items[j], h.items[i]
	h.items[i].index = i
	h.items[j].index = j
}
func (h *frontierHeap) Push(x any) {
	it := x.(*FrontierItem)
	it.index = len(h.items)
	h.items = append(h.items, it)
}
func (h *frontierHeap) Pop() any {
	old := h.items
	n := len(old)
	it := old[n-1]
	old[n-1] = nil
	h.items = old[:n-1]
	return it
}

// Frontier deduplicates normalized URLs and orders candidates via BFS, DFS, or BestFirst scoring.
type Frontier struct {
	mu         sync.Mutex
	seen       map[string]struct{}
	pq         frontierHeap
	seq        uint64
	queryTerms []string
}

func NewFrontier(strategy model.CrawlStrategy, scoreQuery string) *Frontier {
	var terms []string
	for _, w := range strings.Fields(strings.ToLower(scoreQuery)) {
		if len(w) >= 2 {
			terms = append(terms, w)
		}
	}
	f := &Frontier{
		seen:       make(map[string]struct{}, 256),
		pq:         frontierHeap{strategy: strategy},
		queryTerms: terms,
	}
	heap.Init(&f.pq)
	return f
}

// NormalizeURL strips fragments and trailing slash ambiguities for deduplication.
func NormalizeURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	u.Fragment = ""
	u.Host = strings.ToLower(u.Host)
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

func (f *Frontier) ScoreLink(targetURL, anchorText string) float64 {
	if len(f.queryTerms) == 0 {
		return 1.0
	}
	hay := strings.ToLower(targetURL + " " + anchorText)
	score := 0.0
	for _, t := range f.queryTerms {
		if strings.Contains(hay, t) {
			score += 1.0
		}
	}
	return score
}

func (f *Frontier) Push(rawURL, anchorText string, depth int) bool {
	norm := NormalizeURL(rawURL)
	if norm == "" {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.seen[norm]; exists {
		return false
	}
	f.seen[norm] = struct{}{}
	f.seq++
	heap.Push(&f.pq, &FrontierItem{
		URL:      norm,
		Depth:    depth,
		Priority: f.ScoreLink(norm, anchorText),
		Seq:      f.seq,
	})
	return true
}

func (f *Frontier) Pop() (*FrontierItem, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pq.Len() == 0 {
		return nil, false
	}
	return heap.Pop(&f.pq).(*FrontierItem), true
}

func (f *Frontier) Len() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pq.Len()
}
