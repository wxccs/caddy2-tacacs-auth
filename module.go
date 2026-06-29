package caddy2_tacacs_auth

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/caddyauth"
	"github.com/patrickmn/go-cache"
	"go.uber.org/zap"
)

// init registers the HTTPTacacsAuth module with Caddy during package initialization
func init() {
	caddy.RegisterModule(HTTPTacacsAuth{})
}

// HTTPTacacsAuth implements Caddy's authentication provider interface for TACACS+ based HTTP authentication
// Configuration parameters can be set via Caddyfile or JSON configuration
// - Servers: List of TACACS+ server addresses
// - Secret: Shared secret for communication with TACACS+ servers
// - Mode: Authentication mode, can be "pap" (default) or "ascii"
// - Realm: HTTP basic authentication realm prompt
// - Timeout: Connection timeout, default is 3 seconds
// - CacheTTL: Authentication cache lifetime, set to 0s to disable cache (default)
// - TrustedProxies: CIDR ranges of trusted reverse proxies. When the direct
//   peer (req.RemoteAddr) falls within one of these ranges, the real client IP
//   is taken from the X-Forwarded-For / X-Real-IP headers and sent to the
//   TACACS+ server as the NAC (rem_addr) address. Otherwise the peer address
//   is used and forwarding headers are ignored, preventing NAC spoofing.
// - cache: Internal cache instance for storing authentication results
// - logger: Caddy logger

type HTTPTacacsAuth struct {
	Servers        []string `json:"servers,omitempty"`
	Secret         string   `json:"secret,omitempty"`
	Mode           string   `json:"mode,omitempty"`
	Realm          string   `json:"realm,omitempty"`
	Timeout        string   `json:"timeout,omitempty"`
	CacheTTL       string   `json:"cache_ttl,omitempty"`
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	trustedNets    []*net.IPNet
	cache          *cache.Cache
	logger         *zap.Logger
}

// CaddyModule returns module information, meeting Caddy's module interface requirements
func (HTTPTacacsAuth) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.authentication.providers.tacacs_auth",        // Module unique identifier
		New: func() caddy.Module { return new(HTTPTacacsAuth) }, // Module instance creation function
	}
}

// Provision validates configuration and initializes middleware, meeting Caddy's Provisioner interface
func (hta *HTTPTacacsAuth) Provision(ctx caddy.Context) error {
	// Get Caddy logger
	hta.logger = ctx.Logger()

	// Validate required configuration parameters
	if len(hta.Servers) == 0 {
		return fmt.Errorf("no TACACS servers configured")
	}
	if hta.Secret == "" {
		return fmt.Errorf("missing TACACS shared secret")
	}

	// Set default timeout
	if hta.Timeout == "" {
		hta.Timeout = "3s"
	}

	// Set default cache TTL
	if hta.CacheTTL == "" {
		hta.CacheTTL = "0s"
	}

	// Initialize authentication cache
	cacheTTL, err := time.ParseDuration(hta.CacheTTL)
	if err != nil {
		return fmt.Errorf("invalid cache_ttl duration: %v", err)
	}

	// Determine whether to initialize cache based on cache TTL
	// Note: go-cache does not support capacity limits
	if cacheTTL > 0 {
		hta.cache = cache.New(cacheTTL, time.Second) // Set cleanup interval to 1 second
	} else {
		hta.cache = nil // Disable cache
	}

	// Validate and filter valid server addresses
	valid := make([]string, 0, len(hta.Servers))
	for _, s := range hta.Servers {
		if isValidServerAddr(s) {
			valid = append(valid, s)
		} else {
			fmt.Printf("[caddy-tacacs] skipped invalid TACACS server: %s\n", s)
		}
	}
	hta.Servers = valid

	// Ensure at least one valid server exists
	if len(hta.Servers) == 0 {
		return fmt.Errorf("no valid TACACS servers remain after validation")
	}

	// Parse trusted proxy CIDR ranges
	hta.trustedNets = make([]*net.IPNet, 0, len(hta.TrustedProxies))
	for _, c := range hta.TrustedProxies {
		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			return fmt.Errorf("invalid trusted_proxies CIDR %q: %v", c, err)
		}
		hta.trustedNets = append(hta.trustedNets, ipNet)
	}

	return nil
}

// clientNAC returns the network access client (NAC) address to send to the
// TACACS+ server as rem_addr. It uses the direct peer address from
// req.RemoteAddr. When the peer is a trusted proxy (its IP falls within a
// configured trusted_proxies range), the real client IP is recovered from the
// X-Forwarded-For chain (right-to-left, skipping trusted-proxy hops) or, as a
// fallback, the X-Real-IP header. Forwarding headers from an untrusted peer
// are ignored to prevent NAC spoofing.
func (hta HTTPTacacsAuth) clientNAC(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	peerIP := net.ParseIP(host)
	if peerIP == nil || !hta.isTrustedProxy(peerIP) {
		return host
	}

	// Peer is trusted: walk X-Forwarded-For from right to left and return the
	// first address that is not itself a trusted proxy.
	if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			ipStr := strings.TrimSpace(parts[i])
			ip := net.ParseIP(ipStr)
			if ip == nil {
				continue
			}
			if !hta.isTrustedProxy(ip) {
				return ipStr
			}
		}
	}

	// Fall back to X-Real-IP if present and valid.
	if xrip := strings.TrimSpace(req.Header.Get("X-Real-IP")); xrip != "" {
		if net.ParseIP(xrip) != nil {
			return xrip
		}
	}

	// No usable forwarding header; use the peer address.
	return host
}

// isTrustedProxy reports whether ip falls within any configured
// trusted_proxies range.
func (hta HTTPTacacsAuth) isTrustedProxy(ip net.IP) bool {
	for _, n := range hta.trustedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// isValidServerAddr validates whether server address format is correct
// Ensures address follows host:port format
func isValidServerAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return false
	}
	if net.ParseIP(host) == nil && strings.Contains(host, " ") {
		return false
	}
	return true
}

// Authenticate processes HTTP requests and performs TACACS+ authentication, meeting Caddy's Authenticator interface
func (hta HTTPTacacsAuth) Authenticate(w http.ResponseWriter, req *http.Request) (caddyauth.User, bool, error) {
	// Extract username and password from HTTP basic authentication header
	user, pass, ok := req.BasicAuth()
	if !ok || user == "" || pass == "" {
		return hta.promptForCredentials(w, nil)
	}

	// Check cache first for improved authentication performance
	cacheKey := fmt.Sprintf("%s:%s", user, pass)
	if hta.cache != nil {
		if cachedResult, found := hta.cache.Get(cacheKey); found {
			// Cache hit, return cached result directly
			if cachedResult.(bool) {
				return caddyauth.User{ID: user}, true, nil
			} else {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return hta.promptForCredentials(w, nil)
			}
		}
	}

	// Determine the NAC (rem_addr) to report to the TACACS+ server.
	remAddr := hta.clientNAC(req)

	// Perform TACACS+ authentication
	ok, err := hta.checkTacacsConcurrent(user, pass, remAddr)
	if err != nil {
		// Authentication process error, return 500 error
		http.Error(w, fmt.Sprintf("TACACS error: %v", err), http.StatusInternalServerError)
		return hta.promptForCredentials(w, nil)
	}

	// Cache authentication result
	if hta.cache != nil {
		hta.cache.SetDefault(cacheKey, ok)
	}

	// Authentication failed
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return hta.promptForCredentials(w, nil)
	}

	// Authentication succeeded
	return caddyauth.User{ID: user}, true, nil
}

// promptForCredentials sends authentication prompt to client, sets basic authentication header
func (hta HTTPTacacsAuth) promptForCredentials(w http.ResponseWriter, err error) (caddyauth.User, bool, error) {
	// Set authentication realm name
	realm := hta.Realm
	if realm == "" {
		realm = "restricted" // Default realm name
	}
	// Set WWW-Authenticate header to trigger browser authentication dialog
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, realm))
	return caddyauth.User{}, false, err
}

// Interface guard variables to ensure HTTPTacacsAuth implements necessary interfaces
var (
	_ caddy.Provisioner       = (*HTTPTacacsAuth)(nil) // Ensure Provisioner interface is implemented
	_ caddyauth.Authenticator = (*HTTPTacacsAuth)(nil) // Ensure Authenticator interface is implemented
)
