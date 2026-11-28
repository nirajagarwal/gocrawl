package store

import (
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"lukechampine.com/blake3"
	_ "modernc.org/sqlite"

	"github.com/nirajagarwal/gocrawl/internal/model"
)

const DefaultDictTrainThreshold = 20

type dictCodec struct {
	enc *zstd.Encoder
	dec *zstd.Decoder
}

// Store manages SQLite WAL persistence, per-domain 32 KB zstd dictionary compression,
// packed 8-byte binary Merkle section diffing, origin tier learning, and cached CSS selectors.
type Store struct {
	db             *sql.DB
	plainEnc       *zstd.Encoder
	plainDec       *zstd.Decoder
	dictThreshold  int
	mu             sync.RWMutex
	domainCodecs   map[string]*dictCodec
}

func NewStore(dbPath string, dictThreshold int) (*Store, error) {
	if dictThreshold <= 0 {
		dictThreshold = DefaultDictTrainThreshold
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite single-writer serialized safely; reads remain fast in WAL
	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		`CREATE TABLE IF NOT EXISTS domain_dicts (
			domain TEXT PRIMARY KEY,
			zdict BLOB NOT NULL,
			created_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS pages (
			url TEXT PRIMARY KEY,
			domain TEXT NOT NULL,
			title TEXT NOT NULL DEFAULT '',
			etag TEXT NOT NULL DEFAULT '',
			content_signal TEXT NOT NULL DEFAULT '',
			merkle_root INTEGER NOT NULL,
			sec_digests BLOB NOT NULL,
			zmarkdown BLOB NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_pages_domain ON pages(domain);`,
		`CREATE TABLE IF NOT EXISTS origin_tiers (
			origin_key TEXT PRIMARY KEY,
			winning_tier INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS selector_rules (
			domain TEXT NOT NULL,
			schema_hash TEXT NOT NULL,
			selectors_json TEXT NOT NULL,
			updated_at INTEGER NOT NULL,
			PRIMARY KEY (domain, schema_hash)
		);`,
	}
	for _, q := range pragmas {
		if _, err := db.Exec(q); err != nil {
			db.Close()
			return nil, err
		}
	}

	pEnc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		db.Close()
		return nil, err
	}
	pDec, err := zstd.NewReader(nil)
	if err != nil {
		db.Close()
		return nil, err
	}

	st := &Store{
		db:            db,
		plainEnc:      pEnc,
		plainDec:      pDec,
		dictThreshold: dictThreshold,
		domainCodecs:  make(map[string]*dictCodec),
	}
	if err := st.loadExistingDicts(); err != nil {
		db.Close()
		return nil, err
	}
	return st, nil
}

func (s *Store) loadExistingDicts() error {
	rows, err := s.db.Query(`SELECT domain, zdict FROM domain_dicts`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var dom string
		var dictBytes []byte
		if err := rows.Scan(&dom, &dictBytes); err != nil {
			return err
		}
		if err := s.registerDictCodec(dom, dictBytes); err != nil {
			continue
		}
	}
	return rows.Err()
}

func (s *Store) registerDictCodec(domain string, dictBytes []byte) error {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderDict(dictBytes))
	if err != nil {
		return err
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderDicts(dictBytes))
	if err != nil {
		enc.Close()
		return err
	}
	s.mu.Lock()
	s.domainCodecs[domain] = &dictCodec{enc: enc, dec: dec}
	s.mu.Unlock()
	return nil
}

// Hash64 computes an 8-byte little-endian Blake3 digest.
func Hash64(data []byte) uint64 {
	sum := blake3.Sum256(data)
	return binary.LittleEndian.Uint64(sum[:8])
}

// SplitSections splits Markdown into H1/H2/H3 sections while retaining full ancestor heading breadcrumbs.
func SplitSections(md string) ([]model.Section, uint64, []byte) {
	lines := strings.Split(strings.TrimSpace(md), "\n")
	var sections []model.Section
	var h1, h2, h3 string
	var curLines []string
	var curPath []string

	flush := func() {
		body := strings.TrimSpace(strings.Join(curLines, "\n"))
		if body == "" {
			curLines = curLines[:0]
			return
		}
		pathCopy := append([]string(nil), curPath...)
		d := Hash64([]byte(strings.Join(pathCopy, " > ") + "\n" + body))
		sections = append(sections, model.Section{
			HeadingPath: pathCopy,
			Markdown:    body,
			Digest8:     d,
			TokenCount:  EstimateTokens(body),
		})
		curLines = curLines[:0]
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "# "):
			flush()
			h1 = strings.TrimSpace(strings.TrimPrefix(trimmed, "# "))
			h2, h3 = "", ""
			curPath = []string{h1}
			curLines = append(curLines, line)
		case strings.HasPrefix(trimmed, "## "):
			flush()
			h2 = strings.TrimSpace(strings.TrimPrefix(trimmed, "## "))
			h3 = ""
			curPath = compactNonEmpty(h1, h2)
			curLines = append(curLines, line)
		case strings.HasPrefix(trimmed, "### "):
			flush()
			h3 = strings.TrimSpace(strings.TrimPrefix(trimmed, "### "))
			curPath = compactNonEmpty(h1, h2, h3)
			curLines = append(curLines, line)
		default:
			curLines = append(curLines, line)
		}
	}
	flush()

	packed := make([]byte, len(sections)*8)
	for i, sec := range sections {
		binary.LittleEndian.PutUint64(packed[i*8:(i+1)*8], sec.Digest8)
	}
	merkleRoot := Hash64(packed)
	return sections, merkleRoot, packed
}

func compactNonEmpty(vals ...string) []string {
	var out []string
	for _, v := range vals {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// EstimateTokens provides a fast (~4 chars / word+punct) token estimate aligned with o200k_base.
func EstimateTokens(s string) int {
	if len(s) == 0 {
		return 0
	}
	return (len(s) + 3) / 4
}

type CachedPage struct {
	URL           string
	Domain        string
	Title         string
	ETag          string
	ContentSignal string
	Markdown      string
	Sections      []model.Section
	MerkleRoot    uint64
}

func (s *Store) compress(domain string, raw []byte) []byte {
	s.mu.RLock()
	dc := s.domainCodecs[domain]
	s.mu.RUnlock()
	if dc != nil {
		return dc.enc.EncodeAll(raw, make([]byte, 0, len(raw)/2))
	}
	return s.plainEnc.EncodeAll(raw, make([]byte, 0, len(raw)/2))
}

func (s *Store) decompress(domain string, zblob []byte) ([]byte, error) {
	s.mu.RLock()
	dc := s.domainCodecs[domain]
	s.mu.RUnlock()
	if dc != nil {
		if out, err := dc.dec.DecodeAll(zblob, nil); err == nil {
			return out, nil
		}
	}
	return s.plainDec.DecodeAll(zblob, nil)
}

// GetPage retrieves a cached page if stored.
func (s *Store) GetPage(url string) (*CachedPage, error) {
	var dom, title, etag, sig string
	var mroot int64
	var zmd []byte
	err := s.db.QueryRow(
		`SELECT domain, title, etag, content_signal, merkle_root, zmarkdown FROM pages WHERE url = ?`, url,
	).Scan(&dom, &title, &etag, &sig, &mroot, &zmd)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rawMD, err := s.decompress(dom, zmd)
	if err != nil {
		return nil, err
	}
	md := string(rawMD)
	secs, _, _ := SplitSections(md)
	return &CachedPage{
		URL:           url,
		Domain:        dom,
		Title:         title,
		ETag:          etag,
		ContentSignal: sig,
		Markdown:      md,
		Sections:      secs,
		MerkleRoot:    uint64(mroot),
	}, nil
}

// UpsertAndDiff stores the latest Markdown for a URL, trains a 32 KB domain zstd dictionary once
// the domain reaches dictThreshold pages, and computes a section-level DiffReport against any previous version.
func (s *Store) UpsertAndDiff(url, domain, title, etag, contentSignal, markdown string) ([]model.Section, *model.DiffReport, error) {
	sections, mroot, packed := SplitSections(markdown)

	var oldRoot int64
	var oldDigestsBlob []byte
	prevErr := s.db.QueryRow(`SELECT merkle_root, sec_digests FROM pages WHERE url = ?`, url).Scan(&oldRoot, &oldDigestsBlob)

	var diff *model.DiffReport
	if prevErr == nil {
		if uint64(oldRoot) == mroot {
			totalToks := 0
			for _, sec := range sections {
				totalToks += sec.TokenCount
			}
			diff = &model.DiffReport{
				Unchanged:   true,
				TokensSaved: totalToks,
			}
		} else {
			oldSet := make(map[uint64]struct{}, len(oldDigestsBlob)/8)
			for i := 0; i+8 <= len(oldDigestsBlob); i += 8 {
				oldSet[binary.LittleEndian.Uint64(oldDigestsBlob[i:i+8])] = struct{}{}
			}
			newSet := make(map[uint64]struct{}, len(sections))
			var changed []model.Section
			saved := 0
			for _, sec := range sections {
				newSet[sec.Digest8] = struct{}{}
				if _, existed := oldSet[sec.Digest8]; existed {
					saved += sec.TokenCount
				} else {
					changed = append(changed, sec)
				}
			}
			var removed []uint64
			for d := range oldSet {
				if _, still := newSet[d]; !still {
					removed = append(removed, d)
				}
			}
			diff = &model.DiffReport{
				Unchanged:       false,
				AddedOrModified: changed,
				RemovedDigests:  removed,
				TokensSaved:     saved,
			}
		}
	}

	zblob := s.compress(domain, []byte(markdown))
	_, err := s.db.Exec(
		`INSERT INTO pages (url, domain, title, etag, content_signal, merkle_root, sec_digests, zmarkdown, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(url) DO UPDATE SET
			title=excluded.title, etag=excluded.etag, content_signal=excluded.content_signal,
			merkle_root=excluded.merkle_root, sec_digests=excluded.sec_digests,
			zmarkdown=excluded.zmarkdown, updated_at=excluded.updated_at`,
		url, domain, title, etag, contentSignal, int64(mroot), packed, zblob, time.Now().Unix(),
	)
	if err != nil {
		return sections, diff, err
	}

	s.maybeTrainDomainDict(domain)
	return sections, diff, nil
}

func (s *Store) maybeTrainDomainDict(domain string) {
	if domain == "" {
		return
	}
	s.mu.RLock()
	_, hasDict := s.domainCodecs[domain]
	s.mu.RUnlock()
	if hasDict {
		return
	}

	var cnt int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pages WHERE domain = ?`, domain).Scan(&cnt); err != nil || cnt < s.dictThreshold {
		return
	}

	rows, err := s.db.Query(`SELECT url, zmarkdown FROM pages WHERE domain = ? LIMIT 64`, domain)
	if err != nil {
		return
	}
	type urlDoc struct {
		url string
		raw []byte
	}
	var samples [][]byte
	var existing []urlDoc
	var historyBuf []byte
	for rows.Next() {
		var u string
		var zb []byte
		if rows.Scan(&u, &zb) == nil {
			if raw, decErr := s.plainDec.DecodeAll(zb, nil); decErr == nil && len(raw) > 64 {
				samples = append(samples, raw)
				existing = append(existing, urlDoc{url: u, raw: raw})
				if len(historyBuf) < 32768 {
					historyBuf = append(historyBuf, raw...)
				}
			}
		}
	}
	rows.Close()
	if len(samples) < s.dictThreshold {
		return
	}
	if len(historyBuf) > 32768 {
		historyBuf = historyBuf[:32768]
	}

	dictID := crc32.ChecksumIEEE([]byte(domain))
	if dictID == 0 {
		dictID = 1
	}
	dictBytes, err := zstd.BuildDict(zstd.BuildDictOptions{
		ID:       dictID,
		Contents: samples,
		History:  historyBuf,
		Level:    zstd.SpeedDefault,
	})
	if err != nil || len(dictBytes) == 0 {
		return
	}

	if err := s.registerDictCodec(domain, dictBytes); err != nil {
		return
	}
	_, _ = s.db.Exec(
		`INSERT OR IGNORE INTO domain_dicts (domain, zdict, created_at) VALUES (?, ?, ?)`,
		domain, dictBytes, time.Now().Unix(),
	)
	// Re-encode the warmup rows under the newly trained dictionary so the entire domain benefits immediately!
	for _, item := range existing {
		recompressed := s.compress(domain, item.raw)
		_, _ = s.db.Exec(`UPDATE pages SET zmarkdown = ? WHERE url = ?`, recompressed, item.url)
	}
}

// Origin Tier Learning Cache
func (s *Store) GetOriginTier(originKey string) (model.Tier, bool) {
	var t int
	err := s.db.QueryRow(`SELECT winning_tier FROM origin_tiers WHERE origin_key = ?`, originKey).Scan(&t)
	if err != nil {
		return model.Tier1StealthHTTP, false
	}
	return model.Tier(t), true
}

func (s *Store) SetOriginTier(originKey string, tier model.Tier) {
	_, _ = s.db.Exec(
		`INSERT INTO origin_tiers (origin_key, winning_tier, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(origin_key) DO UPDATE SET winning_tier=excluded.winning_tier, updated_at=excluded.updated_at`,
		originKey, int(tier), time.Now().Unix(),
	)
}

// Selector Rules Cache (M6)
func (s *Store) GetSelectors(domain, schemaHash string) (map[string]string, bool) {
	var raw string
	err := s.db.QueryRow(
		`SELECT selectors_json FROM selector_rules WHERE domain = ? AND schema_hash = ?`,
		domain, schemaHash,
	).Scan(&raw)
	if err != nil {
		return nil, false
	}
	var out map[string]string
	if json.Unmarshal([]byte(raw), &out) != nil || len(out) == 0 {
		return nil, false
	}
	return out, true
}

func (s *Store) SaveSelectors(domain, schemaHash string, rules map[string]string) error {
	b, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO selector_rules (domain, schema_hash, selectors_json, updated_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(domain, schema_hash) DO UPDATE SET selectors_json=excluded.selectors_json, updated_at=excluded.updated_at`,
		domain, schemaHash, string(b), time.Now().Unix(),
	)
	return err
}

func (s *Store) CheckpointAndClose() error {
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`)
	s.plainEnc.Close()
	s.plainDec.Close()
	s.mu.Lock()
	for _, dc := range s.domainCodecs {
		dc.enc.Close()
		dc.dec.Close()
	}
	s.mu.Unlock()
	return s.db.Close()
}
