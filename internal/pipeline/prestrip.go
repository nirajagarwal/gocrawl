package pipeline

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"

	"github.com/nirajagarwal/gocrawl/internal/model"
)

// PrestripOutput holds the sanitized main HTML fragment, extracted document title, and discovered links.
type PrestripOutput struct {
	Title         string
	CleanMainHTML string
	Links         []model.DiscoveredLink
}

var dropTagsAlways = map[string]bool{
	"script":   true,
	"style":    true,
	"svg":      true,
	"noscript": true,
	"iframe":   true,
	"nav":      true,
	"footer":   true,
	"aside":    true,
	"template": true,
}

func hasClassToken(classAttr string, targets ...string) bool {
	if classAttr == "" {
		return false
	}
	for _, tok := range strings.Fields(classAttr) {
		for _, t := range targets {
			if strings.EqualFold(tok, t) {
				return true
			}
		}
	}
	return false
}

func isInlineStyleHidden(style string) bool {
	if style == "" {
		return false
	}
	var b strings.Builder
	b.Grow(len(style))
	for _, r := range style {
		if r != ' ' && r != '\t' && r != '\n' && r != '\r' {
			b.WriteRune(r)
		}
	}
	norm := strings.ToLower(b.String())
	return strings.Contains(norm, "display:none") ||
		strings.Contains(norm, "visibility:hidden") ||
		strings.Contains(norm, "opacity:0;") ||
		strings.HasSuffix(norm, "opacity:0") ||
		strings.Contains(norm, "font-size:0")
}

func getAttr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val, true
		}
	}
	return "", false
}

func shouldDropNode(n *html.Node, insideMainOrArticle bool) bool {
	if n.Type != html.ElementNode {
		return false
	}
	tag := strings.ToLower(n.Data)
	if dropTagsAlways[tag] {
		return true
	}
	// Preserve <header> inside <main> or <article> (e.g. HTML5 <main><header><h1>), drop page-level chrome headers!
	if tag == "header" && !insideMainOrArticle {
		return true
	}
	if _, hasHidden := getAttr(n, "hidden"); hasHidden {
		return true
	}
	if aria, ok := getAttr(n, "aria-hidden"); ok && strings.EqualFold(strings.TrimSpace(aria), "true") {
		return true
	}
	if cls, ok := getAttr(n, "class"); ok {
		if hasClassToken(cls, "line-number", "cookie-modal", "cookie-banner", "ad-rail") {
			return true
		}
	}
	if st, ok := getAttr(n, "style"); ok && isInlineStyleHidden(st) {
		return true
	}
	return false
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
			b.WriteByte(' ')
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return strings.Join(strings.Fields(b.String()), " ")
}

// PrestripAndExtract parses HTML once, extracts title + resolved links, removes hidden/boilerplate/prompt-injection
// DOM nodes (while preserving <header> inside <main>/<article>), and returns the isolated main landmark HTML.
func PrestripAndExtract(rawHTML []byte, pageURL string) (*PrestripOutput, error) {
	doc, err := html.Parse(bytes.NewReader(rawHTML))
	if err != nil {
		return nil, err
	}

	baseParsed, _ := url.Parse(pageURL)
	var baseHost string
	if baseParsed != nil {
		baseHost = strings.ToLower(baseParsed.Hostname())
	}

	var title string
	var links []model.DiscoveredLink
	seenLinks := make(map[string]struct{})
	var mainNode *html.Node
	var bodyNode *html.Node

	// Pass 1: Extract <title>, collect visible <a> links, locate <main>/<article>/[role="main"], and prune hidden/noise subtrees.
	var pruneAndInspect func(n *html.Node, inMain bool)
	pruneAndInspect = func(n *html.Node, inMain bool) {
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			if tag == "body" && bodyNode == nil {
				bodyNode = n
			}
			role, _ := getAttr(n, "role")
			isLandmark := tag == "main" || tag == "article" || strings.EqualFold(role, "main")
			if isLandmark {
				inMain = true
				if mainNode == nil {
					mainNode = n
				}
			}
			if tag == "title" && title == "" {
				title = nodeText(n)
			}
			if tag == "a" && baseParsed != nil {
				if href, ok := getAttr(n, "href"); ok {
					if u, err := baseParsed.Parse(strings.TrimSpace(href)); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
						u.Fragment = ""
						uStr := u.String()
						if _, dup := seenLinks[uStr]; !dup {
							seenLinks[uStr] = struct{}{}
							links = append(links, model.DiscoveredLink{
								URL:        uStr,
								AnchorText: nodeText(n),
								Internal:   strings.EqualFold(u.Hostname(), baseHost),
							})
						}
					}
				}
			}
		}

		var next *html.Node
		for c := n.FirstChild; c != nil; c = next {
			next = c.NextSibling
			if shouldDropNode(c, inMain) {
				n.RemoveChild(c)
				continue
			}
			pruneAndInspect(c, inMain)
		}
	}
	pruneAndInspect(doc, false)

	target := mainNode
	if target == nil || len(nodeText(target)) < 20 {
		if bodyNode != nil {
			target = bodyNode
		} else {
			target = doc
		}
	}

	var buf bytes.Buffer
	_ = html.Render(&buf, target)
	return &PrestripOutput{
		Title:         title,
		CleanMainHTML: buf.String(),
		Links:         links,
	}, nil
}
