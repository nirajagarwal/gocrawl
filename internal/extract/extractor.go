package extract

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/PuerkitoBio/goquery"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"lukechampine.com/blake3"

	"github.com/nirajagarwal/gocrawl/internal/scheduler"
	"github.com/nirajagarwal/gocrawl/internal/store"
)

var numExtractRe = regexp.MustCompile(`-?\d+(?:\.\d+)?`)

type ExtractOutput struct {
	JSON       json.RawMessage
	SLMInvoked bool
	CacheHit   bool
}

type compiledSchemaEntry struct {
	schema    *jsonschema.Schema
	propTypes map[string]string // propertyName -> "number" | "integer" | "boolean" | "string"
}

// Extractor executes cached CSS selectors in ~0.2ms via goquery/cascadia, validates against JSON Schema,
// and triggers single-flight SLM selector synthesis (self-healing) on cache miss or template drift.
type Extractor struct {
	store      *store.Store
	dispatcher *scheduler.ThreeBudgetDispatcher
	mu         sync.RWMutex
	provider   SLMProvider
	schemas    map[string]*compiledSchemaEntry
}

func NewExtractor(st *store.Store, disp *scheduler.ThreeBudgetDispatcher, provider SLMProvider) *Extractor {
	return &Extractor{
		store:      st,
		dispatcher: disp,
		provider:   provider,
		schemas:    make(map[string]*compiledSchemaEntry),
	}
}

func (e *Extractor) SetProvider(p SLMProvider) {
	e.mu.Lock()
	if e.provider != nil {
		e.provider.Close()
	}
	e.provider = p
	e.mu.Unlock()
}

func (e *Extractor) getProvider() SLMProvider {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.provider
}

func hashSchema(raw json.RawMessage) string {
	sum := blake3.Sum256(bytes.TrimSpace(raw))
	return hex.EncodeToString(sum[:12])
}

func (e *Extractor) getOrCompileSchema(schemaHash string, raw json.RawMessage) (*compiledSchemaEntry, error) {
	e.mu.RLock()
	if existing, ok := e.schemas[schemaHash]; ok {
		e.mu.RUnlock()
		return existing, nil
	}
	e.mu.RUnlock()

	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid JSON schema: %w", err)
	}
	comp := jsonschema.NewCompiler()
	resURL := "urn:gocrawl:schema:" + schemaHash
	if err := comp.AddResource(resURL, doc); err != nil {
		return nil, err
	}
	sch, err := comp.Compile(resURL)
	if err != nil {
		return nil, err
	}

	// Inspect top-level property types for smart string->number/boolean coercion during CSS text extraction
	propTypes := make(map[string]string)
	var rawMap struct {
		Properties map[string]struct {
			Type any `json:"type"`
		} `json:"properties"`
	}
	if json.Unmarshal(raw, &rawMap) == nil {
		for k, v := range rawMap.Properties {
			if ts, ok := v.Type.(string); ok {
				propTypes[k] = ts
			}
		}
	}

	entry := &compiledSchemaEntry{schema: sch, propTypes: propTypes}
	e.mu.Lock()
	e.schemas[schemaHash] = entry
	e.mu.Unlock()
	return entry, nil
}

func applySelectorsAndValidate(cleanHTML string, rules map[string]string, sch *compiledSchemaEntry) (json.RawMessage, error) {
	if len(rules) == 0 || cleanHTML == "" {
		return nil, errors.New("empty rules or HTML")
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(cleanHTML))
	if err != nil {
		return nil, err
	}

	obj := make(map[string]any, len(rules))
	for field, cssSel := range rules {
		selStr := strings.TrimSpace(cssSel)
		if selStr == "" {
			return nil, fmt.Errorf("empty selector for field %s", field)
		}
		matched := doc.Find(selStr).First()
		if matched.Length() == 0 {
			return nil, fmt.Errorf("selector %q matched 0 elements for %s", selStr, field)
		}
		txt := strings.Join(strings.Fields(matched.Text()), " ")
		if txt == "" {
			// Fallback to content/value attribute if text is empty
			if v, ok := matched.Attr("content"); ok && v != "" {
				txt = strings.TrimSpace(v)
			}
		}
		if txt == "" {
			return nil, fmt.Errorf("empty extracted text for %s", field)
		}

		switch sch.propTypes[field] {
		case "number":
			cleanNum := strings.ReplaceAll(txt, ",", "")
			m := numExtractRe.FindString(cleanNum)
			if m == "" {
				return nil, fmt.Errorf("no numeric value in %q for %s", txt, field)
			}
			fVal, pErr := strconv.ParseFloat(m, 64)
			if pErr != nil {
				return nil, pErr
			}
			obj[field] = fVal
		case "integer":
			cleanNum := strings.ReplaceAll(txt, ",", "")
			m := numExtractRe.FindString(cleanNum)
			if m == "" {
				return nil, fmt.Errorf("no integer value in %q for %s", txt, field)
			}
			fVal, pErr := strconv.ParseFloat(m, 64)
			if pErr != nil {
				return nil, pErr
			}
			obj[field] = int64(fVal)
		case "boolean":
			lt := strings.ToLower(txt)
			obj[field] = lt == "true" || lt == "yes" || lt == "1" || strings.Contains(lt, "in stock")
		default:
			obj[field] = txt
		}
	}

	rawOut, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(rawOut))
	if err != nil {
		return nil, err
	}
	if err := sch.schema.Validate(inst); err != nil {
		return nil, fmt.Errorf("schema validation failed: %w", err)
	}
	return rawOut, nil
}

func validateRawJSON(raw json.RawMessage, sch *compiledSchemaEntry) error {
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	return sch.schema.Validate(inst)
}

func (e *Extractor) Extract(
	ctx context.Context,
	domain string,
	cleanMainHTML string,
	markdown string,
	schemaRaw json.RawMessage,
) (*ExtractOutput, error) {
	schHash := hashSchema(schemaRaw)
	sch, err := e.getOrCompileSchema(schHash, schemaRaw)
	if err != nil {
		return nil, err
	}

	// 1. Fast Path (<0.3ms): Try cached CSS selectors for (domain, schemaHash)
	if e.store != nil {
		if cachedRules, ok := e.store.GetSelectors(domain, schHash); ok {
			if validJSON, vErr := applySelectorsAndValidate(cleanMainHTML, cachedRules, sch); vErr == nil {
				return &ExtractOutput{
					JSON:       validJSON,
					SLMInvoked: false,
					CacheHit:   true,
				}, nil
			}
			// Schema validation or selector lookup failed (site redesign / drift!) -> proceed to Self-Heal!
		}
	}

	prov := e.getProvider()
	if prov == nil {
		return nil, errors.New("selector cache miss and no SLM provider configured")
	}

	releaseSLM, err := e.dispatcher.Acquire(ctx, scheduler.BudgetSLM, domain)
	if err != nil {
		return nil, err
	}
	defer releaseSLM(0, 200)

	// Re-check cache after acquiring single-flight SLM lock in case a concurrent goroutine just healed this domain!
	if e.store != nil {
		if cachedRules, ok := e.store.GetSelectors(domain, schHash); ok {
			if validJSON, vErr := applySelectorsAndValidate(cleanMainHTML, cachedRules, sch); vErr == nil {
				return &ExtractOutput{
					JSON:       validJSON,
					SLMInvoked: false,
					CacheHit:   true,
				}, nil
			}
		}
	}

	// 2. Synthesize-Once & Verify Path
	if cleanMainHTML != "" {
		if newRules, sErr := prov.SynthesizeSelectors(ctx, cleanMainHTML, schemaRaw); sErr == nil {
			if validJSON, vErr := applySelectorsAndValidate(cleanMainHTML, newRules, sch); vErr == nil {
				if e.store != nil {
					_ = e.store.SaveSelectors(domain, schHash, newRules)
				}
				return &ExtractOutput{
					JSON:       validJSON,
					SLMInvoked: true,
					CacheHit:   false,
				}, nil
			}
		}
	}

	// 3. Single-page Direct Extraction Fallback
	directJSON, dErr := prov.ExtractDirect(ctx, markdown, schemaRaw)
	if dErr != nil {
		return nil, dErr
	}
	if vErr := validateRawJSON(directJSON, sch); vErr != nil {
		return nil, fmt.Errorf("direct SLM extraction failed schema validation: %w", vErr)
	}
	return &ExtractOutput{
		JSON:       directJSON,
		SLMInvoked: true,
		CacheHit:   false,
	}, nil
}

func (e *Extractor) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.provider != nil {
		e.provider.Close()
	}
}
