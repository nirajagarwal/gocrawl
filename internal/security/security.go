package security

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/nirajagarwal/gocrawl/internal/model"
)

var (
	ErrBlockedHost      = errors.New("security: host not in allowed list")
	ErrBlockedIP        = errors.New("security: resolved IP blocked by SSRF/enclave policy")
	ErrNoValidAddresses = errors.New("security: no permitted IP addresses resolved")
)

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

// SafeDialer resolves DNS upfront, validates all candidate IPs against SecurityPolicy,
// and dials the literal IP:port directly to eliminate DNS-rebinding TOCTOU attacks.
type SafeDialer struct {
	policy       model.SecurityPolicy
	enclaveCIDRs []netip.Prefix
	allowedHosts map[string]struct{}
	resolver     *net.Resolver
	rawDialer    *net.Dialer
}

func NewSafeDialer(policy model.SecurityPolicy) (*SafeDialer, error) {
	var prefixes []netip.Prefix
	for _, raw := range policy.AllowedEnclaveCIDRs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid enclave CIDR %q: %w", raw, err)
		}
		prefixes = append(prefixes, p)
	}
	hosts := make(map[string]struct{}, len(policy.AllowedHosts))
	for _, h := range policy.AllowedHosts {
		hosts[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	return &SafeDialer{
		policy:       policy,
		enclaveCIDRs: prefixes,
		allowedHosts: hosts,
		resolver:     net.DefaultResolver,
		rawDialer: &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		},
	}, nil
}

func isPrivateOrReserved(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		cgnatPrefix.Contains(ip) ||
		benchmarkPrefix.Contains(ip)
}

func (sd *SafeDialer) inEnclaveAllowlist(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range sd.enclaveCIDRs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckAddr validates a single netip.Addr against the active SecurityPolicy.
func (sd *SafeDialer) CheckAddr(ip netip.Addr) error {
	ip = ip.Unmap()
	inEnclave := sd.inEnclaveAllowlist(ip)
	if sd.policy.OfflineEnclaveOnly && !inEnclave {
		return fmt.Errorf("%w: %s outside offline enclave allowlist", ErrBlockedIP, ip)
	}
	if sd.policy.BlockPrivateNetworks && isPrivateOrReserved(ip) && !inEnclave {
		return fmt.Errorf("%w: private/reserved address %s", ErrBlockedIP, ip)
	}
	return nil
}

func (sd *SafeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid port %q: %w", portStr, err)
	}

	if len(sd.allowedHosts) > 0 {
		if _, ok := sd.allowedHosts[strings.ToLower(host)]; !ok {
			return nil, fmt.Errorf("%w: %s", ErrBlockedHost, host)
		}
	}

	var candidates []netip.Addr
	if literalIP, parseErr := netip.ParseAddr(host); parseErr == nil {
		candidates = []netip.Addr{literalIP}
	} else {
		resolved, lookupErr := sd.resolver.LookupNetIP(ctx, "ip", host)
		if lookupErr != nil {
			return nil, lookupErr
		}
		candidates = resolved
	}

	var lastErr error
	for _, ip := range candidates {
		if err := sd.CheckAddr(ip); err != nil {
			lastErr = err
			continue
		}
		target := netip.AddrPortFrom(ip.Unmap(), uint16(portNum)).String()
		conn, dialErr := sd.rawDialer.DialContext(ctx, network, target)
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrNoValidAddresses
}

// SanitizeInvisibleUnicode strips zero-width joiners, bidi overrides, and Unicode tag
// characters (U+E0000..U+E007F) commonly used to smuggle indirect prompt injections.
func SanitizeInvisibleUnicode(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		if (r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x206F) ||
			r == 0xFEFF ||
			(r >= 0xE0000 && r <= 0xE007F) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
