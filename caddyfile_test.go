package caddy2_tacacs_auth

import (
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/caddyauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// parseCaddyfileTokens drives httpcaddyfile's token stream into parseCaddyfile
// and extracts the resulting HTTPTacacsAuth from the caddyauth.Authentication
// wrapper.
func parseCaddyfileTokens(t *testing.T, body string) (HTTPTacacsAuth, error) {
	t.Helper()
	disp := caddyfile.NewTestDispenser("tacacs_auth {\n" + body + "\n}")
	// Helper embeds *caddyfile.Dispenser; only the dispenser is needed for
	// parseCaddyfile, the private fields are unused and left zero.
	h := httpcaddyfile.Helper{Dispenser: disp}
	mh, err := parseCaddyfile(h)
	if err != nil {
		return HTTPTacacsAuth{}, err
	}
	auth, ok := mh.(caddyauth.Authentication)
	if !ok {
		return HTTPTacacsAuth{}, nil
	}
	raw, ok := auth.ProvidersRaw["tacacs_auth"]
	if !ok {
		return HTTPTacacsAuth{}, nil
	}
	var hta HTTPTacacsAuth
	if err := json.Unmarshal(raw, &hta); err != nil {
		return HTTPTacacsAuth{}, err
	}
	return hta, nil
}

// TestParseCaddyfile_FullConfig verifies that all directives are parsed
// correctly into the module configuration.
func TestParseCaddyfile_FullConfig(t *testing.T) {
	cfg, err := parseCaddyfileTokens(t, `
		servers 192.0.2.10:49 192.0.2.11:49
		secret sharedsecret
		mode pap
		realm "Restricted Area"
		timeout 5s
		cache_ttl 10m
	`)
	require.NoError(t, err)
	assert.Equal(t, []string{"192.0.2.10:49", "192.0.2.11:49"}, cfg.Servers)
	assert.Equal(t, "sharedsecret", cfg.Secret)
	assert.Equal(t, "pap", cfg.Mode)
	assert.Equal(t, "Restricted Area", cfg.Realm)
	assert.Equal(t, "5s", cfg.Timeout)
	assert.Equal(t, "10m", cfg.CacheTTL)
}

// TestParseCaddyfile_DefaultMode verifies that omitting mode defaults to pap.
func TestParseCaddyfile_DefaultMode(t *testing.T) {
	cfg, err := parseCaddyfileTokens(t, `
		servers 192.0.2.10:49
		secret sharedsecret
	`)
	require.NoError(t, err)
	assert.Equal(t, "pap", cfg.Mode)
}

// TestParseCaddyfile_MissingServers verifies that omitting servers fails.
func TestParseCaddyfile_MissingServers(t *testing.T) {
	_, err := parseCaddyfileTokens(t, `
		secret sharedsecret
	`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "server")
}

// TestParseCaddyfile_MissingSecret verifies that omitting secret fails.
func TestParseCaddyfile_MissingSecret(t *testing.T) {
	_, err := parseCaddyfileTokens(t, `
		servers 192.0.2.10:49
	`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "secret")
}

// TestParseCaddyfile_InvalidTimeout verifies that a malformed timeout fails.
func TestParseCaddyfile_InvalidTimeout(t *testing.T) {
	_, err := parseCaddyfileTokens(t, `
		servers 192.0.2.10:49
		secret sharedsecret
		timeout not-a-duration
	`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "timeout")
}

// TestParseCaddyfile_InvalidCacheTTL verifies that a malformed cache_ttl fails.
func TestParseCaddyfile_InvalidCacheTTL(t *testing.T) {
	_, err := parseCaddyfileTokens(t, `
		servers 192.0.2.10:49
		secret sharedsecret
		cache_ttl not-a-duration
	`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cache_ttl")
}

// TestParseCaddyfile_ServerMissingPort verifies that a server address without
// a port fails parsing.
func TestParseCaddyfile_ServerMissingPort(t *testing.T) {
	_, err := parseCaddyfileTokens(t, `
		servers 192.0.2.10
		secret sharedsecret
	`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "port")
}

// TestParseCaddyfile_UnrecognizedDirective verifies that an unknown directive
// fails parsing.
func TestParseCaddyfile_UnrecognizedDirective(t *testing.T) {
	_, err := parseCaddyfileTokens(t, `
		servers 192.0.2.10:49
		secret sharedsecret
		unknown_directive value
	`)
	require.Error(t, err)
}

// TestParseCaddyfile_SecretRequiresValue verifies that an empty secret fails.
func TestParseCaddyfile_SecretRequiresValue(t *testing.T) {
	_, err := parseCaddyfileTokens(t, `
		servers 192.0.2.10:49
		secret
	`)
	require.Error(t, err)
}

// TestParseCaddyfile_IPv6Address verifies that IPv6 server addresses parse.
func TestParseCaddyfile_IPv6Address(t *testing.T) {
	cfg, err := parseCaddyfileTokens(t, `
		servers [::1]:49
		secret sharedsecret
	`)
	require.NoError(t, err)
	assert.Equal(t, []string{"[::1]:49"}, cfg.Servers)
}
