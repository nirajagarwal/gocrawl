package extract

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nirajagarwal/gocrawl/internal/model"
)

// SLMProvider abstracts local OpenAI-compatible chat inference for CSS selector synthesis & fallback JSON extraction.
type SLMProvider interface {
	SynthesizeSelectors(ctx context.Context, cleanMainHTML string, schema json.RawMessage) (map[string]string, error)
	ExtractDirect(ctx context.Context, markdown string, schema json.RawMessage) (json.RawMessage, error)
	Close()
}

// HybridMLXSupervisor implements your selected Hybrid M6 architecture:
// 1. Probes an already-running local OpenAI-compatible endpoint (e.g. mlx_lm.server, Ollama, OS model router) in 60ms.
// 2. If none is active and AllowLazySpawn is enabled, lazily spawns an ephemeral mlx_lm.server child process.
// 3. Automatically reaps the spawned worker via SIGTERM after IdleTTL (default 45s) so ~4 GB Unified Memory is freed.
type HybridMLXSupervisor struct {
	cfg          model.SLMConfig
	httpClient   *http.Client
	probeClient  *http.Client
	mu           sync.Mutex
	spawnedCmd   *exec.Cmd
	spawnedURL   string
	idleTimer    *time.Timer
	inFlight     int
}

func NewHybridMLXSupervisor(cfg model.SLMConfig) *HybridMLXSupervisor {
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = 45 * time.Second
	}
	if cfg.ModelID == "" {
		cfg.ModelID = "mlx-community/Qwen2.5-Coder-7B-Instruct-4bit"
	}
	return &HybridMLXSupervisor{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: 90 * time.Second,
		},
		probeClient: &http.Client{
			Timeout: 80 * time.Millisecond,
		},
	}
}

func (s *HybridMLXSupervisor) probeEndpoint(baseURL string) bool {
	if baseURL == "" {
		return false
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(baseURL, "/")+"/models", nil)
	if err != nil {
		return false
	}
	resp, err := s.probeClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 500
}

func discoverMLXPython(configured string) string {
	if configured != "" {
		if _, err := os.Stat(configured); err == nil {
			return configured
		}
	}
	if envBin := os.Getenv("GOCRAWL_PYTHON_BIN"); envBin != "" {
		if _, err := os.Stat(envBin); err == nil {
			return envBin
		}
	}
	if venv := os.Getenv("VIRTUAL_ENV"); venv != "" {
		p := filepath.Join(venv, "bin", "python")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	var candidates []string
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, ".venv/bin/python"),
			filepath.Join(home, "mlx-env/bin/python"),
		)
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	if p, err := exec.LookPath("python3"); err == nil {
		return p
	}
	return ""
}

func freeLocalPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func (s *HybridMLXSupervisor) resolveActiveEndpoint(ctx context.Context) (string, error) {
	if !s.cfg.Enabled {
		return "", errors.New("SLM integration disabled")
	}

	// 1. Check external local endpoint first (zero memory cost to gocrawl!)
	if s.cfg.EndpointURL != "" && s.probeEndpoint(s.cfg.EndpointURL) {
		return strings.TrimRight(s.cfg.EndpointURL, "/"), nil
	}

	s.mu.Lock()
	if s.spawnedCmd != nil && s.spawnedURL != "" && s.probeEndpoint(s.spawnedURL) {
		s.resetIdleTimerLocked()
		u := s.spawnedURL
		s.mu.Unlock()
		return u, nil
	}
	s.mu.Unlock()

	if !s.cfg.AllowLazySpawn {
		return "", fmt.Errorf("no active SLM server at %s and lazy spawn disabled", s.cfg.EndpointURL)
	}

	// 2. Lazily spawn ephemeral mlx_lm.server
	pyBin := discoverMLXPython(s.cfg.PythonBin)
	if pyBin == "" {
		return "", errors.New("python3 with mlx_lm not found for lazy SLM spawn")
	}
	port, err := freeLocalPort()
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	if s.spawnedCmd != nil && s.spawnedURL != "" && s.probeEndpoint(s.spawnedURL) {
		s.resetIdleTimerLocked()
		u := s.spawnedURL
		s.mu.Unlock()
		return u, nil
	}

	cmd := exec.Command(pyBin, "-m", "mlx_lm.server", "--model", s.cfg.ModelID, "--host", "127.0.0.1", "--port", fmt.Sprintf("%d", port))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		s.mu.Unlock()
		return "", fmt.Errorf("failed to start mlx_lm.server: %w", err)
	}
	baseURL := fmt.Sprintf("http://127.0.0.1:%d/v1", port)
	s.spawnedCmd = cmd
	s.spawnedURL = baseURL
	s.resetIdleTimerLocked()
	s.mu.Unlock()

	// Poll readiness up to 25s
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if s.probeEndpoint(baseURL) {
			return baseURL, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return "", errors.New("timed out waiting for ephemeral mlx_lm.server readiness")
}

func (s *HybridMLXSupervisor) resetIdleTimerLocked() {
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	if s.inFlight > 0 || s.spawnedCmd == nil {
		return
	}
	s.idleTimer = time.AfterFunc(s.cfg.IdleTTL, func() {
		s.reapSpawnedWorker()
	})
}

func (s *HybridMLXSupervisor) reapSpawnedWorker() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inFlight > 0 {
		return // Never reap while an inference call is actively running!
	}
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	if s.spawnedCmd != nil && s.spawnedCmd.Process != nil {
		_ = syscall.Kill(-s.spawnedCmd.Process.Pid, syscall.SIGTERM)
		done := make(chan error, 1)
		cmd := s.spawnedCmd
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	s.spawnedCmd = nil
	s.spawnedURL = ""
}

func (s *HybridMLXSupervisor) chatCompletion(ctx context.Context, prompt string, maxTokens int) (string, error) {
	s.mu.Lock()
	s.inFlight++
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.inFlight--
		s.resetIdleTimerLocked()
		s.mu.Unlock()
	}()

	baseURL, err := s.resolveActiveEndpoint(ctx)
	if err != nil {
		return "", err
	}

	payload := map[string]any{
		"model":       s.cfg.ModelID,
		"temperature": 0.0,
		"max_tokens":  maxTokens,
		"messages": []map[string]string{
			{"role": "user", "content": prompt},
		},
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("SLM HTTP %d: %s", resp.StatusCode, string(respBytes))
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil || len(parsed.Choices) == 0 {
		return "", errors.New("empty choices from SLM endpoint")
	}
	return parsed.Choices[0].Message.Content, nil
}

func extractFirstJSONObject(s string) string {
	if idx := strings.Index(s, "```json"); idx != -1 {
		s = s[idx+7:]
		if end := strings.Index(s, "```"); end != -1 {
			s = s[:end]
		}
	} else if idx := strings.Index(s, "```"); idx != -1 {
		s = s[idx+3:]
		if end := strings.Index(s, "```"); end != -1 {
			s = s[:end]
		}
	}
	start := strings.IndexByte(s, '{')
	if start == -1 {
		return ""
	}
	depth := 0
	inStr := false
	esc := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}

func (s *HybridMLXSupervisor) SynthesizeSelectors(ctx context.Context, cleanMainHTML string, schema json.RawMessage) (map[string]string, error) {
	if len(cleanMainHTML) > 8000 {
		cleanMainHTML = cleanMainHTML[:8000]
	}
	prompt := fmt.Sprintf(
		"Given the target JSON Schema and HTML snippet below, return ONLY a raw JSON object mapping each top-level property name in the schema to a standard CSS3 selector (use tag, .class, #id, [attr], or :nth-child; do NOT use XPath or :contains) that uniquely selects its element in the HTML. Output raw JSON only, with no explanation.\n\nJSON Schema:\n%s\n\nHTML:\n%s\n\nJSON:",
		string(schema), cleanMainHTML,
	)
	raw, err := s.chatCompletion(ctx, prompt, 200)
	if err != nil {
		return nil, err
	}
	m := extractFirstJSONObject(raw)
	if m == "" {
		return nil, errors.New("no JSON object found in SLM selector response")
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(m), &out); err != nil || len(out) == 0 {
		return nil, errors.New("invalid selector map JSON from SLM")
	}
	return out, nil
}

func (s *HybridMLXSupervisor) ExtractDirect(ctx context.Context, markdown string, schema json.RawMessage) (json.RawMessage, error) {
	if len(markdown) > 10000 {
		markdown = markdown[:10000]
	}
	prompt := fmt.Sprintf(
		"Extract structured data matching the JSON Schema below from the Markdown document. Return ONLY a raw JSON object.\n\nJSON Schema:\n%s\n\nDocument:\n%s\n\nJSON:",
		string(schema), markdown,
	)
	raw, err := s.chatCompletion(ctx, prompt, 280)
	if err != nil {
		return nil, err
	}
	m := extractFirstJSONObject(raw)
	if m == "" || !json.Valid([]byte(m)) {
		return nil, errors.New("no valid JSON object returned by direct SLM extraction")
	}
	return json.RawMessage(m), nil
}

func (s *HybridMLXSupervisor) Close() {
	s.reapSpawnedWorker()
}
