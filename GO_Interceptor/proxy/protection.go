package proxy

import (
	"net/http"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"

	tlsi "scrappingdetection/go-interceptor/tls"
)

const (
	requestsPerSecond = 20              // sustained rate allowed per visitor
	requestBurst      = 100             // a page load sends many requests at once
	visitorTTL        = 3 * time.Minute // forget visitors idle for this long
)

// securityHeaders adds the standard security headers to every response.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}

type visitor struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// rateLimit answers 429 to visitors that exceed the allowed rate.
//
// Local addresses are not limited: without a PROXY header every visitor appears
// to come from the relay, and they would all share a single quota.
func rateLimit(next http.Handler) http.Handler {
	var mu sync.Mutex
	visitors := make(map[netip.Prefix]*visitor)
	lastCleanup := time.Now()

	allow := func(key netip.Prefix) bool {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if now.Sub(lastCleanup) > time.Minute {
			for k, v := range visitors {
				if now.Sub(v.lastSeen) > visitorTTL {
					delete(visitors, k)
				}
			}
			lastCleanup = now
		}
		v, ok := visitors[key]
		if !ok {
			v = &visitor{limiter: rate.NewLimiter(requestsPerSecond, requestBurst)}
			visitors[key] = v
		}
		v.lastSeen = now
		return v.limiter.Allow()
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// RemoteAddr comes from the connection, unlike X-Forwarded-For which a client can forge.
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && !tlsi.IsLocalAddr(r.RemoteAddr) {
			if !allow(visitorKey(ap.Addr())) {
				w.Header().Set("Retry-After", "5")
				http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// visitorKey groups IPv6 addresses by /64, the usual size of a single subscriber.
func visitorKey(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap().WithZone("")
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(ip, bits).Masked()
}
