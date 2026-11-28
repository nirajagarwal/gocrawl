package acquire

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

var rscPushRe = regexp.MustCompile(`self\.__next_f\.push\(\[\s*\d+\s*,\s*("(?:\\.|[^"\\])*")\s*\]\)`)

// SniffHydrationAndAssess inspects an HTML byte slice for Next.js (__NEXT_DATA__ & RSC flight payloads),
// JSON-LD (application/ld+json), and visible static word count to decide whether JS execution can be skipped.
func SniffHydrationAndAssess(rawHTML []byte) (payloads []json.RawMessage, needsJSRender bool) {
	doc, err := html.Parse(bytes.NewReader(rawHTML))
	if err != nil {
		return nil, false
	}

	var visibleWords int
	var hasAppShellDiv bool

	var walk func(*html.Node, bool)
	walk = func(n *html.Node, skipText bool) {
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			if tag == "script" {
				skipText = true
				var idAttr, typeAttr string
				for _, a := range n.Attr {
					switch strings.ToLower(a.Key) {
					case "id":
						idAttr = a.Val
					case "type":
						typeAttr = strings.ToLower(strings.TrimSpace(a.Val))
					}
				}
				scriptBody := collectRawText(n)
				if idAttr == "__NEXT_DATA__" || typeAttr == "application/ld+json" {
					trimmed := strings.TrimSpace(scriptBody)
					if json.Valid([]byte(trimmed)) {
						payloads = append(payloads, json.RawMessage(trimmed))
					}
				} else if strings.Contains(scriptBody, "self.__next_f.push") {
					matches := rscPushRe.FindAllStringSubmatch(scriptBody, -1)
					for _, m := range matches {
						if len(m) >= 2 {
							var unquoted string
							if json.Unmarshal([]byte(m[1]), &unquoted) == nil {
								trimmed := strings.TrimSpace(unquoted)
								if json.Valid([]byte(trimmed)) {
									payloads = append(payloads, json.RawMessage(trimmed))
								}
							}
						}
					}
				}
			} else if tag == "style" || tag == "svg" || tag == "noscript" {
				skipText = true
			} else if tag == "div" {
				for _, a := range n.Attr {
					if strings.EqualFold(a.Key, "id") {
						v := strings.ToLower(a.Val)
						if (v == "app" || v == "root" || v == "__next") && n.FirstChild == nil {
							hasAppShellDiv = true
						}
					}
				}
			}
		} else if n.Type == html.TextNode && !skipText {
			visibleWords += len(strings.Fields(n.Data))
		}

		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, skipText)
		}
	}
	walk(doc, false)

	// Needs Tier 2/3 JS execution if page has very little visible text (< 30 words), no extracted hydration JSON,
	// and exhibits an empty SPA mount root or <script> bundle.
	if visibleWords < 30 && len(payloads) == 0 && (hasAppShellDiv || bytes.Contains(rawHTML, []byte("<script"))) {
		return payloads, true
	}
	return payloads, false
}

func collectRawText(n *html.Node) string {
	var b strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.TextNode {
			b.WriteString(c.Data)
		}
	}
	return b.String()
}
