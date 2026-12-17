package web

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
)

// defaultTrustedProxies covers loopback and private networks, which is where the
// bundled nginx frontend container lives (Docker bridge networks are RFC1918).
var defaultTrustedProxies = []string{
	"127.0.0.0/8", "::1/128",
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
}

var (
	trustedProxiesOnce sync.Once
	trustedProxies     []netip.Prefix
)

// loadTrustedProxies parses HONEYPOT_TRUSTED_PROXIES (comma-separated CIDRs or IPs).
// Set it to "none" to never trust forwarding headers.
func loadTrustedProxies() []netip.Prefix {
	trustedProxiesOnce.Do(func() {
		raw := strings.TrimSpace(os.Getenv("HONEYPOT_TRUSTED_PROXIES"))
		trustedProxies = parseProxyList(raw)
	})
	return trustedProxies
}

func parseProxyList(raw string) []netip.Prefix {
	if strings.EqualFold(raw, "none") {
		return nil
	}
	entries := defaultTrustedProxies
	if raw != "" {
		entries = strings.Split(raw, ",")
	}
	var out []netip.Prefix
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if !strings.Contains(e, "/") {
			if a, err := netip.ParseAddr(e); err == nil {
				out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
				continue
			}
		}
		p, err := netip.ParsePrefix(e)
		if err != nil {
			log.Printf("[WEB] Ignoring invalid HONEYPOT_TRUSTED_PROXIES entry %q: %v\n", e, err)
			continue
		}
		out = append(out, p.Masked())
	}
	return out
}

func isTrustedProxy(addr netip.Addr, proxies []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range proxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// resolveClientIP returns the real client IP. X-Real-IP (set by our nginx from
// $remote_addr) is honoured only when the direct peer is a trusted proxy and the
// header holds a single valid IP. X-Forwarded-For is ignored because clients can
// prepend arbitrary values to it.
func resolveClientIP(remoteAddr, xRealIP string, proxies []netip.Prefix) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	peer = peer.Unmap()

	if isTrustedProxy(peer, proxies) {
		if fwd, err := netip.ParseAddr(strings.TrimSpace(xRealIP)); err == nil {
			return fwd.Unmap().String()
		}
	}
	return peer.String()
}

func getClientIP(r *http.Request) string {
	return resolveClientIP(r.RemoteAddr, r.Header.Get("X-Real-IP"), loadTrustedProxies())
}
