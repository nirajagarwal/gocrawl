package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/nirajagarwal/gocrawl/pkg/gocrawl"
)

// NewDaemonHandler returns an http.Handler serving /v1/health, /v1/scrape, and streaming NDJSON /v1/crawl
// over either a local Unix domain socket (preferred for OS apps) or TCP localhost.
func NewDaemonHandler(eng *gocrawl.Engine) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "engine": "gocrawl"})
	})

	mux.HandleFunc("POST /v1/scrape", func(w http.ResponseWriter, r *http.Request) {
		var req gocrawl.ScrapeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := eng.Scrape(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})

	mux.HandleFunc("POST /v1/crawl", func(w http.ResponseWriter, r *http.Request) {
		var req gocrawl.CrawlRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		flusher, _ := w.(http.Flusher)
		enc := json.NewEncoder(w)
		for res, err := range eng.CrawlStream(r.Context(), req) {
			if err != nil {
				_ = enc.Encode(map[string]string{"error": err.Error()})
			} else if res != nil {
				_ = enc.Encode(res)
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	})

	return mux
}

// ListenAndServeDaemon binds either a Unix domain socket ("unix:///path/to.sock") or TCP address ("127.0.0.1:8787").
func ListenAndServeDaemon(ctx context.Context, listenAddr string, eng *gocrawl.Engine) error {
	var ln net.Listener
	var err error
	if strings.HasPrefix(listenAddr, "unix://") {
		sockPath := strings.TrimPrefix(listenAddr, "unix://")
		if len(sockPath) >= 104 {
			return os.ErrInvalid // macOS sockaddr_un.sun_path limit is 104 bytes
		}
		_ = os.Remove(sockPath)
		ln, err = net.Listen("unix", sockPath)
	} else {
		ln, err = net.Listen("tcp", listenAddr)
	}
	if err != nil {
		return err
	}

	srv := &http.Server{Handler: NewDaemonHandler(eng)}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err = srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
