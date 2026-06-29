package caddy2_tacacs_auth

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/caddyauth"
)

func init() {
	// Register the directive as a handler
	httpcaddyfile.RegisterHandlerDirective("tacacs_auth", parseCaddyfile)

	// For Caddy v2.10.2, we need to ensure the directive is recognized
	// as an ordered handler by properly implementing the necessary interfaces
	// Users will need to specify the order in their Caddyfile if needed:
	// order tacacs_auth before basic_auth
	httpcaddyfile.RegisterDirectiveOrder("tacacs_auth", httpcaddyfile.Before, "basic_auth")
}

// parseCaddyfile sets up the HTTPTacacsAuth middleware from Caddyfile configuration.
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	h.Next() // consume directive name

	var hta HTTPTacacsAuth

	for h.NextBlock(0) {
		switch h.Val() {

		case "servers":
			args := h.RemainingArgs()
			if len(args) == 0 {
				return nil, h.Err("servers requires at least one address")
			}

			for _, s := range args {
				if !strings.Contains(s, ":") {
					return nil, h.Errf("invalid TACACS server address: %s (must include port)", s)
				}
				host, port, err := net.SplitHostPort(s)
				if err != nil || host == "" || port == "" {
					return nil, h.Errf("invalid TACACS server format: %s", s)
				}
				hta.Servers = append(hta.Servers, s)
			}

		case "secret":
			if !h.NextArg() {
				return nil, h.Err("secret requires a value")
			}
			hta.Secret = h.Val()

		case "mode":
			if !h.NextArg() {
				return nil, h.Err("mode requires a value")
			}
			hta.Mode = h.Val()

		case "realm":
			if !h.NextArg() {
				return nil, h.Err("realm requires a value")
			}
			hta.Realm = h.Val()

		case "timeout":
			if !h.NextArg() {
				return nil, h.Err("timeout requires a duration value (e.g. 3s)")
			}
			_, err := time.ParseDuration(h.Val())
			if err != nil {
				return nil, h.Errf("invalid timeout duration: %v", err)
			}
			hta.Timeout = h.Val()

		case "cache_ttl":
			if !h.NextArg() {
				return nil, h.Err("cache_ttl requires a duration value (e.g. 300s)")
			}
			_, err := time.ParseDuration(h.Val())
			if err != nil {
				return nil, h.Errf("invalid cache_ttl duration: %v", err)
			}
			hta.CacheTTL = h.Val()

		case "trusted_proxies":
			args := h.RemainingArgs()
			if len(args) == 0 {
				return nil, h.Err("trusted_proxies requires at least one CIDR")
			}
			for _, c := range args {
				if _, _, err := net.ParseCIDR(c); err != nil {
					return nil, h.Errf("invalid trusted_proxies CIDR %q: %v", c, err)
				}
				hta.TrustedProxies = append(hta.TrustedProxies, c)
			}

		default:
			return nil, h.Errf("unrecognized directive: %s", h.Val())
		}
	}

	if len(hta.Servers) == 0 {
		return nil, fmt.Errorf("at least one TACACS server must be defined")
	}
	if hta.Secret == "" {
		return nil, fmt.Errorf("tacacs secret must be set")
	}
	if hta.Mode == "" {
		hta.Mode = "pap"
	}
	return caddyauth.Authentication{
		ProvidersRaw: caddy.ModuleMap{
			"tacacs_auth": caddyconfig.JSON(hta, nil),
		},
	}, nil
}
