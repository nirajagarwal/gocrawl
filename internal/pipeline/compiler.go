package pipeline

import (
	"bytes"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	htmltomarkdown "github.com/JohannesKaufmann/html-to-markdown/v2"
	"github.com/PuerkitoBio/goquery"

	"github.com/nirajagarwal/gocrawl/internal/security"
	"github.com/nirajagarwal/gocrawl/internal/store"
	"github.com/nirajagarwal/gocrawl/internal/model"
)

var mdLinkRe = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^)\s]+)\)`)

// CompileInput supplies raw content (either native edge Markdown or HTML) to Compiler.
type CompileInput struct {
	URL         string
	Domain      string
	ContentType string
	Body        []byte
	FitQuery    string
}

// CompiledDoc is the structured output of the cleaning & Markdown compiler.
type CompiledDoc struct {
	Title         string
	CleanMainHTML string
	Markdown      string
	FitMarkdown   string
	Sections      []model.Section
	Links         []model.DiscoveredLink
}

type domainWarmup struct {
	pagesSeen int
	counts    map[uint64]int
	ready     map[uint64]struct{}
}

// Compiler implements streaming pre-stripping, 3-page cross-page boilerplate subtree deduplication,
// 2D rowspan/colspan GFM table expansion, reference-footer URL compaction, and ancestor-preserving BM25 Fit Markdown.
type Compiler struct {
	mu      sync.RWMutex
	domains map[string]*domainWarmup
}

func NewCompiler() *Compiler {
	return &Compiler{
		domains: make(map[string]*domainWarmup),
	}
}

// WarmupDomain inspects up to 3 pages per domain to learn recurring boilerplate block digests (>=3/3 occurrences).
func (c *Compiler) WarmupDomain(domain string, rawHTML []byte) {
	if domain == "" || len(rawHTML) == 0 {
		return
	}
	c.mu.Lock()
	dw, ok := c.domains[domain]
	if !ok {
		dw = &domainWarmup{
			counts: make(map[uint64]int),
			ready:  make(map[uint64]struct{}),
		}
		c.domains[domain] = dw
	}
	if dw.pagesSeen >= 3 {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(rawHTML))
	if err != nil {
		return
	}
	pageHashes := make(map[uint64]struct{})
	doc.Find("div, section, aside, header, footer").Each(func(_ int, s *goquery.Selection) {
		txt := strings.Join(strings.Fields(s.Text()), " ")
		if len(txt) >= 40 && len(txt) <= 4000 {
			tag := goquery.NodeName(s)
			h := store.Hash64([]byte(tag + ":" + txt))
			pageHashes[h] = struct{}{}
		}
	})

	c.mu.Lock()
	defer c.mu.Unlock()
	if dw.pagesSeen >= 3 {
		return
	}
	dw.pagesSeen++
	for h := range pageHashes {
		dw.counts[h]++
		if dw.pagesSeen == 3 && dw.counts[h] >= 3 {
			dw.ready[h] = struct{}{}
		}
	}
}

func (c *Compiler) getBoilerplateHashes(domain string) map[uint64]struct{} {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if dw, ok := c.domains[domain]; ok && len(dw.ready) > 0 {
		return dw.ready
	}
	return nil
}

// extractAndRender2DTables replaces HTML <table> elements with unique placeholders before html-to-markdown runs,
// then swaps in properly newline-delimited 2D GFM tables (handling rowspan & colspan cleanly!).
func extractAndRender2DTables(fragmentHTML string, bpHashes map[uint64]struct{}) (string, map[string]string) {
	if !strings.Contains(fragmentHTML, "<table") && len(bpHashes) == 0 {
		return fragmentHTML, nil
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(fragmentHTML))
	if err != nil {
		return fragmentHTML, nil
	}

	if len(bpHashes) > 0 {
		doc.Find("div, section, aside").Each(func(_ int, s *goquery.Selection) {
			txt := strings.Join(strings.Fields(s.Text()), " ")
			if len(txt) >= 40 && len(txt) <= 4000 {
				h := store.Hash64([]byte(goquery.NodeName(s) + ":" + txt))
				if _, isBP := bpHashes[h]; isBP {
					s.Remove()
				}
			}
		})
	}

	placeholders := make(map[string]string)
	tblIdx := 0
	doc.Find("table").Each(func(_ int, tbl *goquery.Selection) {
		gfm := renderTableToGFM(tbl)
		if gfm != "" {
			token := fmt.Sprintf("GOCRAWLTABLETOKEN%04dEND", tblIdx)
			tblIdx++
			placeholders[token] = gfm
			tbl.ReplaceWithHtml("<p>" + token + "</p>")
		}
	})

	outHTML, err := doc.Find("body").Html()
	if err != nil || outHTML == "" {
		outHTML, _ = doc.Html()
	}
	return outHTML, placeholders
}

func renderTableToGFM(tbl *goquery.Selection) string {
	rows := tbl.Find("tr")
	numRows := rows.Length()
	if numRows == 0 {
		return ""
	}

	grid := make([][]*string, numRows)
	for i := range grid {
		grid[i] = make([]*string, 16)
	}
	maxCol := 0

	rows.Each(func(rIdx int, tr *goquery.Selection) {
		cIdx := 0
		tr.ChildrenFiltered("th, td").Each(func(_ int, cell *goquery.Selection) {
			for cIdx < len(grid[rIdx]) && grid[rIdx][cIdx] != nil {
				cIdx++
			}
			txt := strings.ReplaceAll(strings.Join(strings.Fields(cell.Text()), " "), "|", `\|`)
			rs := 1
			if v, ok := cell.Attr("rowspan"); ok {
				if parsed, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && parsed > 1 {
					rs = parsed
				}
			}
			cs := 1
			if v, ok := cell.Attr("colspan"); ok {
				if parsed, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && parsed > 1 {
					cs = parsed
				}
			}

			for dr := 0; dr < rs; dr++ {
				for dc := 0; dc < cs; dc++ {
					rr := rIdx + dr
					cc := cIdx + dc
					if rr < len(grid) {
						if cc >= len(grid[rr]) {
							ext := make([]*string, cc+4)
							copy(ext, grid[rr])
							grid[rr] = ext
						}
						val := txt
						grid[rr][cc] = &val
						if cc+1 > maxCol {
							maxCol = cc + 1
						}
					}
				}
			}
			cIdx += cs
		})
	})

	if maxCol == 0 {
		return ""
	}
	var b strings.Builder
	for rIdx, row := range grid {
		b.WriteByte('|')
		for cIdx := 0; cIdx < maxCol; cIdx++ {
			val := ""
			if cIdx < len(row) && row[cIdx] != nil {
				val = *row[cIdx]
			}
			b.WriteByte(' ')
			b.WriteString(val)
			b.WriteString(" |")
		}
		b.WriteByte('\n')
		if rIdx == 0 {
			b.WriteByte('|')
			for cIdx := 0; cIdx < maxCol; cIdx++ {
				b.WriteString(" --- |")
			}
			b.WriteByte('\n')
		}
	}
	return strings.TrimSpace(b.String())
}

var trackingParamPrefixes = []string{"utm_", "fbclid", "gclid", "mc_cid", "mc_eid", "tracking_id", "ref"}

func cleanTrackingParams(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return rawURL
	}
	q := u.Query()
	changed := false
	for k := range q {
		lk := strings.ToLower(k)
		for _, pfx := range trackingParamPrefixes {
			if lk == pfx || strings.HasPrefix(lk, pfx) {
				q.Del(k)
				changed = true
				break
			}
		}
	}
	if !changed {
		return rawURL
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// CompactReferenceLinks converts verbose inline [anchor](url) links into numbered [anchor][1] references.
func CompactReferenceLinks(md string) string {
	urlIndex := make(map[string]int)
	var ordered []string

	compacted := mdLinkRe.ReplaceAllStringFunc(md, func(match string) string {
		sub := mdLinkRe.FindStringSubmatch(match)
		if len(sub) < 3 {
			return match
		}
		anchor := sub[1]
		cleanU := cleanTrackingParams(sub[2])
		idx, ok := urlIndex[cleanU]
		if !ok {
			ordered = append(ordered, cleanU)
			idx = len(ordered)
			urlIndex[cleanU] = idx
		}
		return fmt.Sprintf("[%s][%d]", anchor, idx)
	})

	if len(ordered) == 0 {
		return compacted
	}
	var b strings.Builder
	b.WriteString(strings.TrimSpace(compacted))
	b.WriteString("\n\n")
	for i, u := range ordered {
		fmt.Fprintf(&b, "[%d]: %s\n", i+1, u)
	}
	return b.String()
}

// BuildFitMarkdown filters sections using Okapi BM25 against query while reconstructing parent H1/H2 headings
// above every surviving section so LLM readers never lose structural context.
func BuildFitMarkdown(sections []model.Section, query string) string {
	terms := tokenizeTerms(query)
	if len(terms) == 0 || len(sections) == 0 {
		return ""
	}

	nDocs := float64(len(sections))
	docTokens := make([][]string, len(sections))
	df := make(map[string]int, len(terms))
	totalLen := 0

	for i, sec := range sections {
		toks := tokenizeTerms(strings.Join(sec.HeadingPath, " ") + " " + sec.Markdown)
		docTokens[i] = toks
		totalLen += len(toks)
		seenInDoc := make(map[string]bool)
		for _, t := range toks {
			seenInDoc[t] = true
		}
		for _, qt := range terms {
			if seenInDoc[qt] {
				df[qt]++
			}
		}
	}
	avgDL := float64(totalLen) / math.Max(nDocs, 1.0)
	const k1 = 1.5
	const bParam = 0.75

	scores := make([]float64, len(sections))
	maxScore := 0.0
	for i := range sections {
		tf := make(map[string]int)
		for _, t := range docTokens[i] {
			tf[t]++
		}
		dl := float64(len(docTokens[i]))
		score := 0.0
		for _, qt := range terms {
			f := float64(tf[qt])
			if f == 0 {
				continue
			}
			docFreq := float64(df[qt])
			idf := math.Log(1.0 + (nDocs-docFreq+0.5)/(docFreq+0.5))
			score += idf * (f * (k1 + 1.0)) / (f + k1*(1.0-bParam+bParam*(dl/math.Max(avgDL, 1.0))))
		}
		scores[i] = score
		if score > maxScore {
			maxScore = score
		}
	}

	if maxScore <= 0 {
		return ""
	}
	cutoff := maxScore * 0.35
	var kept []model.Section
	for i, sec := range sections {
		if scores[i] >= cutoff {
			kept = append(kept, sec)
		}
	}

	if len(kept) == 0 {
		return ""
	}

	// Reconstruct ancestor headings without repeating already-emitted parent headings!
	emittedHeadings := make(map[string]bool)
	var out strings.Builder
	for _, sec := range kept {
		for depth, hTitle := range sec.HeadingPath {
			prefix := strings.Repeat("#", depth+1) + " " + hTitle
			// Only emit ancestor heading if this section's Markdown doesn't start with it and we haven't emitted it yet
			if !strings.HasPrefix(strings.TrimSpace(sec.Markdown), prefix) && !emittedHeadings[prefix] {
				out.WriteString(prefix)
				out.WriteString("\n\n")
				emittedHeadings[prefix] = true
			} else if strings.HasPrefix(strings.TrimSpace(sec.Markdown), prefix) {
				emittedHeadings[prefix] = true
			}
		}
		out.WriteString(strings.TrimSpace(sec.Markdown))
		out.WriteString("\n\n")
	}
	return strings.TrimSpace(out.String())
}

func tokenizeTerms(s string) []string {
	var out []string
	var cur strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			if cur.Len() >= 2 {
				out = append(out, cur.String())
			}
			cur.Reset()
		}
	}
	if cur.Len() >= 2 {
		out = append(out, cur.String())
	}
	return out
}

// Compile transforms either native edge Markdown or raw HTML into clean, injection-free Markdown + sections.
func (c *Compiler) Compile(in CompileInput) (*CompiledDoc, error) {
	if strings.Contains(strings.ToLower(in.ContentType), "text/markdown") {
		cleanMD := security.SanitizeInvisibleUnicode(CompactReferenceLinks(string(in.Body)))
		secs, _, _ := store.SplitSections(cleanMD)
		title := ""
		if len(secs) > 0 && len(secs[0].HeadingPath) > 0 {
			title = secs[0].HeadingPath[0]
		}
		var fitMD string
		if in.FitQuery != "" {
			fitMD = BuildFitMarkdown(secs, in.FitQuery)
		}
		return &CompiledDoc{
			Title:       title,
			Markdown:    cleanMD,
			FitMarkdown: fitMD,
			Sections:    secs,
		}, nil
	}

	c.WarmupDomain(in.Domain, in.Body)
	pre, err := PrestripAndExtract(in.Body, in.URL)
	if err != nil {
		return nil, err
	}

	bpHashes := c.getBoilerplateHashes(in.Domain)
	tableHandledHTML, placeholders := extractAndRender2DTables(pre.CleanMainHTML, bpHashes)

	rawMD, err := htmltomarkdown.ConvertString(tableHandledHTML)
	if err != nil {
		return nil, err
	}
	for tok, gfm := range placeholders {
		rawMD = strings.ReplaceAll(rawMD, tok, "\n\n"+gfm+"\n\n")
	}

	cleanMD := security.SanitizeInvisibleUnicode(CompactReferenceLinks(rawMD))
	secs, _, _ := store.SplitSections(cleanMD)
	var fitMD string
	if in.FitQuery != "" {
		fitMD = BuildFitMarkdown(secs, in.FitQuery)
	}
	return &CompiledDoc{
		Title:         pre.Title,
		CleanMainHTML: pre.CleanMainHTML,
		Markdown:      cleanMD,
		FitMarkdown:   fitMD,
		Sections:      secs,
		Links:         pre.Links,
	}, nil
}
