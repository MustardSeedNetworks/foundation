// SPDX-License-Identifier: BUSL-1.1

package route

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/MustardSeedNetworks/foundation/pkg/csrf"
)

// Fixed response-header values. They are the fleet's policy, not a product's:
// seed, stem and niac had drifted apart on Referrer-Policy, which is how a
// header ends up weaker in one product than the others.
const (
	hstsValue = "max-age=31536000; includeSubDomains"
	// no-referrer, because these daemons run at private addresses and a
	// link out to documentation should not hand the destination that address.
	referrerPolicy    = "no-referrer"
	permissionsPolicy = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=()"
)

// SecurityHeaders sets the browser hardening headers on every response: the
// product's Content-Security-Policy, nosniff, frame denial, no referrer, a
// Permissions-Policy that turns off device features, and HSTS on TLS
// connections only (on plaintext it would be ignored, and the plaintext
// listener exists to redirect).
//
// The CSP is the product's because its sources differ (a websocket in
// connect-src, a font host). It must be set: a page without one is the
// unhardened case this middleware exists to prevent.
func SecurityHeaders(csp string) (Middleware, error) {
	if strings.TrimSpace(csp) == "" {
		return nil, errors.New("route: SecurityHeaders needs a Content-Security-Policy")
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Security-Policy", csp)
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", referrerPolicy)
			h.Set("Permissions-Policy", permissionsPolicy)
			if r.TLS != nil {
				h.Set("Strict-Transport-Security", hstsValue)
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}

// CORS is the cross-origin policy. Every admitted origin may send credentials,
// which is why the set is closed: a page it admits can act with the
// operator's session.
type CORS struct {
	// Origins are other pages admitted, exactly as a browser sends them:
	// lower-case "scheme://host[:port]", no path. "*" and "null" are refused:
	// the spec forbids "*" with credentials, and "null" is what a sandboxed
	// frame or a file:// page sends, so admitting it admits anyone.
	Origins []string
	// Private also admits loopback and private-network origins (RFC 1918,
	// IPv6 ULA, "localhost"). Off unless the operator opts in: a hostile page
	// elsewhere on the LAN could otherwise ride the operator's session.
	Private bool
	// Headers are request headers a preflight admits beyond Content-Type,
	// Authorization and the CSRF header, such as a step-up header.
	Headers []string
	// Expose are response headers a cross-origin page may read.
	Expose []string
}

// CodeCORSRefused is the code [CORS] hands ErrorFunc for an origin it does not
// admit, so the envelope can name the right next step.
const CodeCORSRefused = "cors_origin_refused"

const corsMethods = "GET, POST, PUT, PATCH, DELETE, OPTIONS"

// corsMaxAge is how long a browser may cache a preflight, in seconds.
const corsMaxAge = "3600"

// Middleware returns the CORS middleware, or an error naming the first origin
// in c.Origins that is not admissible. A request without an Origin header, or
// from the daemon's own origin, passes untouched: it is not cross-origin. A
// request from any origin not admitted is refused with 403 through writeErr
// rather than passed on without headers, because a browser still sends a
// simple cross-origin POST and only hides the answer.
func (c CORS) Middleware(writeErr ErrorFunc) (Middleware, error) {
	if writeErr == nil {
		return nil, errors.New("route: CORS needs an ErrorFunc")
	}
	allowed := make(map[string]bool, len(c.Origins))
	for _, o := range c.Origins {
		if err := checkOrigin(o); err != nil {
			return nil, err
		}
		allowed[o] = true
	}
	allowHeaders := strings.Join(append([]string{"Content-Type", "Authorization", csrf.HeaderName}, c.Headers...), ", ")
	expose := strings.Join(c.Expose, ", ")

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin == "" {
				next.ServeHTTP(w, r)
				return
			}
			// The answer depends on Origin, so a shared cache must key on it.
			w.Header().Add("Vary", "Origin")
			if sameOrigin(origin, r.Host) {
				next.ServeHTTP(w, r)
				return
			}
			if !allowed[origin] && (!c.Private || !privateOrigin(origin)) {
				writeErr(w, r, http.StatusForbidden, CodeCORSRefused, "Requests from this page's origin are not allowed.")
				return
			}
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Credentials", "true")
			if expose != "" {
				h.Set("Access-Control-Expose-Headers", expose)
			}
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				h.Set("Access-Control-Allow-Methods", corsMethods)
				h.Set("Access-Control-Allow-Headers", allowHeaders)
				h.Set("Access-Control-Max-Age", corsMaxAge)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}

// checkOrigin admits only the exact form a browser sends, so a configured
// origin either matches byte for byte or is refused at startup instead of
// silently never matching.
func checkOrigin(o string) error {
	switch o {
	case "*":
		return errors.New(`route: CORS origin "*" cannot be paired with credentials; list each origin`)
	case "null":
		return errors.New(`route: CORS origin "null" admits sandboxed frames and file:// pages; it cannot be allowed`)
	}
	u, err := url.Parse(o)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" ||
		u.Scheme+"://"+strings.ToLower(u.Host) != o {
		return fmt.Errorf("route: CORS origin %q is not of the form scheme://host[:port] in lower case", o)
	}
	return nil
}

// sameOrigin reports whether origin names the host the request was sent to.
func sameOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, host)
}

// privateOrigin reports a loopback or private-network origin. The host must
// parse as an address outright, so "192.168.1.1.attacker.example" is not one.
func privateOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate()
}
