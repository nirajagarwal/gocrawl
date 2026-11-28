package acquire

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	"github.com/nirajagarwal/gocrawl/internal/security"
)

// StealthTransport performs post-DNS SSRF-checked TCP dialing via SafeDialer,
// applies Chrome JA3/JA4 TLS ClientHello impersonation via uTLS on HTTPS,
// multiplexes HTTP/2 connections when ALPN negotiates "h2", and transparently decodes br/zstd/gzip.
type StealthTransport struct {
	dialer    *security.SafeDialer
	h1Plain   *http.Transport
	h2Trans   *http2.Transport
	mu        sync.Mutex
	h2Conns   map[string]*http2.ClientConn
	zstdDec   *zstd.Decoder
}

func NewStealthTransport(dialer *security.SafeDialer, maxIdlePerHost int) *StealthTransport {
	if maxIdlePerHost <= 0 {
		maxIdlePerHost = 64
	}
	zdec, _ := zstd.NewReader(nil)
	st := &StealthTransport{
		dialer:  dialer,
		h2Trans: &http2.Transport{},
		h2Conns: make(map[string]*http2.ClientConn),
		zstdDec: zdec,
	}
	st.h1Plain = &http.Transport{
		DialContext:         dialer.DialContext,
		DialTLSContext:      st.dialTLSHTTP1Only,
		MaxIdleConns:        maxIdlePerHost * 2,
		MaxIdleConnsPerHost: maxIdlePerHost,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true, // We decode gzip/br/zstd uniformly in RoundTrip
	}
	return st
}

func (st *StealthTransport) dialUTLS(ctx context.Context, network, addr string, alpn []string) (*utls.UConn, error) {
	rawConn, err := st.dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		host = addr
	}

	spec, specErr := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if specErr == nil && len(alpn) > 0 {
		for _, ext := range spec.Extensions {
			if alpnExt, ok := ext.(*utls.ALPNExtension); ok {
				alpnExt.AlpnProtocols = alpn
			}
		}
		uConn := utls.UClient(rawConn, &utls.Config{ServerName: host}, utls.HelloCustom)
		if err := uConn.ApplyPreset(&spec); err == nil {
			if err := uConn.HandshakeContext(ctx); err != nil {
				rawConn.Close()
				return nil, err
			}
			return uConn, nil
		}
	}

	// Fallback to standard Chrome Auto preset
	uConn := utls.UClient(rawConn, &utls.Config{ServerName: host}, utls.HelloChrome_Auto)
	if err := uConn.HandshakeContext(ctx); err != nil {
		rawConn.Close()
		return nil, err
	}
	return uConn, nil
}

func (st *StealthTransport) dialTLSHTTP1Only(ctx context.Context, network, addr string) (net.Conn, error) {
	return st.dialUTLS(ctx, network, addr, []string{"http/1.1"})
}

func (st *StealthTransport) getOrDialH2OrFallback(ctx context.Context, req *http.Request) (*http.Response, bool, error) {
	addr := req.URL.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}

	st.mu.Lock()
	existing := st.h2Conns[addr]
	if existing != nil && existing.CanTakeNewRequest() {
		st.mu.Unlock()
		resp, err := existing.RoundTrip(req)
		if err == nil {
			return resp, true, nil
		}
		st.mu.Lock()
		if st.h2Conns[addr] == existing {
			delete(st.h2Conns, addr)
		}
		st.mu.Unlock()
	} else {
		st.mu.Unlock()
	}

	uConn, err := st.dialUTLS(ctx, "tcp", addr, []string{"h2", "http/1.1"})
	if err != nil {
		// Fallback cleanly to stdlib crypto/tls if target middlebox dislikes uTLS extension order
		rawConn, dErr := st.dialer.DialContext(ctx, "tcp", addr)
		if dErr != nil {
			return nil, false, err
		}
		host, _, _ := net.SplitHostPort(addr)
		stdTLS := tls.Client(rawConn, &tls.Config{
			ServerName: host,
			NextProtos: []string{"h2", "http/1.1"},
		})
		if hErr := stdTLS.HandshakeContext(ctx); hErr != nil {
			rawConn.Close()
			return nil, false, hErr
		}
		if stdTLS.ConnectionState().NegotiatedProtocol == "h2" {
			cc, ccErr := st.h2Trans.NewClientConn(stdTLS)
			if ccErr != nil {
				stdTLS.Close()
				return nil, false, ccErr
			}
			st.mu.Lock()
			st.h2Conns[addr] = cc
			st.mu.Unlock()
			resp, rtErr := cc.RoundTrip(req)
			return resp, true, rtErr
		}
		stdTLS.Close()
		return nil, false, nil
	}

	if uConn.ConnectionState().NegotiatedProtocol == "h2" {
		cc, ccErr := st.h2Trans.NewClientConn(uConn)
		if ccErr != nil {
			uConn.Close()
			return nil, false, ccErr
		}
		st.mu.Lock()
		st.h2Conns[addr] = cc
		st.mu.Unlock()
		resp, rtErr := cc.RoundTrip(req)
		return resp, true, rtErr
	}

	// Target chose HTTP/1.1 -> close probe and use pooled HTTP/1.1 uTLS transport
	uConn.Close()
	return nil, false, nil
}

func (st *StealthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Accept-Encoding") == "" {
		req.Header.Set("Accept-Encoding", "zstd, br, gzip")
	}

	var resp *http.Response
	var err error
	if req.URL.Scheme == "https" {
		var handled bool
		resp, handled, err = st.getOrDialH2OrFallback(req.Context(), req)
		if err != nil {
			return nil, err
		}
		if !handled {
			resp, err = st.h1Plain.RoundTrip(req)
			if err != nil {
				return nil, err
			}
		}
	} else {
		resp, err = st.h1Plain.RoundTrip(req)
		if err != nil {
			return nil, err
		}
	}

	if resp != nil && resp.Body != nil {
		enc := resp.Header.Get("Content-Encoding")
		switch enc {
		case "gzip":
			if gr, gErr := gzip.NewReader(resp.Body); gErr == nil {
				resp.Body = &chainedReadCloser{Reader: gr, closer: resp.Body}
				resp.Header.Del("Content-Encoding")
				resp.ContentLength = -1
			}
		case "br":
			resp.Body = &chainedReadCloser{Reader: brotli.NewReader(resp.Body), closer: resp.Body}
			resp.Header.Del("Content-Encoding")
			resp.ContentLength = -1
		case "zstd":
			if zr, zErr := zstd.NewReader(resp.Body); zErr == nil {
				resp.Body = &zstdReadCloser{dec: zr, closer: resp.Body}
				resp.Header.Del("Content-Encoding")
				resp.ContentLength = -1
			}
		}
	}
	return resp, nil
}

type chainedReadCloser struct {
	io.Reader
	closer io.Closer
}

func (c *chainedReadCloser) Close() error {
	if rc, ok := c.Reader.(io.Closer); ok {
		_ = rc.Close()
	}
	return c.closer.Close()
}

type zstdReadCloser struct {
	dec    *zstd.Decoder
	closer io.Closer
}

func (z *zstdReadCloser) Read(p []byte) (int, error) { return z.dec.Read(p) }
func (z *zstdReadCloser) Close() error {
	z.dec.Close()
	return z.closer.Close()
}
