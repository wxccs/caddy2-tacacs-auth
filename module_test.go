package caddy2_tacacs_auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/patrickmn/go-cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// newTestAuth builds an HTTPTacacsAuth pointing at an in-memory TACACS+
// server. It initializes the logger and cache the same way Provision does,
// without needing a full Caddy context.
func newTestAuth(t *testing.T, port int, secret, mode, cacheTTL string) HTTPTacacsAuth {
	t.Helper()
	if cacheTTL == "" {
		cacheTTL = "0s"
	}
	hta := HTTPTacacsAuth{
		Servers:  []string{serverAddr(port)},
		Secret:   secret,
		Mode:     mode,
		Timeout:  "3s",
		CacheTTL: cacheTTL,
		logger:   zap.NewNop(),
	}
	if d, err := time.ParseDuration(cacheTTL); err == nil && d > 0 {
		hta.cache = cache.New(d, time.Second)
	}
	return hta
}

// TestAuthenticate_Success verifies that a valid HTTP basic auth header
// against a live TACACS+ server yields an authenticated user.
func TestAuthenticate_Success(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := newTestAuth(t, port, "k", "pap", "0s")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("alice", "secret123")
	rec := httptest.NewRecorder()
	user, ok, err := hta.Authenticate(rec, req)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "alice", user.ID)
	assert.Equal(t, http.StatusOK, rec.Code, "Authenticate should not write a status on success")
}

// TestAuthenticate_WrongPassword verifies that bad credentials produce a 401
// and a WWW-Authenticate prompt.
func TestAuthenticate_WrongPassword(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := newTestAuth(t, port, "k", "pap", "0s")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("alice", "wrong")
	rec := httptest.NewRecorder()
	_, ok, err := hta.Authenticate(rec, req)
	assert.False(t, ok)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "Basic")
}

// TestAuthenticate_MissingCredentials verifies that a request without basic
// auth is prompted for credentials.
func TestAuthenticate_MissingCredentials(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := newTestAuth(t, port, "k", "pap", "0s")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	_, ok, err := hta.Authenticate(rec, req)
	assert.False(t, ok)
	assert.NoError(t, err)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "Basic")
}

// TestAuthenticate_EmptyUsername verifies that an empty username is rejected
// before reaching the TACACS+ server.
func TestAuthenticate_EmptyUsername(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := newTestAuth(t, port, "k", "pap", "0s")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("", "secret123")
	rec := httptest.NewRecorder()
	_, ok, err := hta.Authenticate(rec, req)
	assert.False(t, ok)
	assert.NoError(t, err)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "Basic")
}

// TestAuthenticate_CacheHit verifies that a successful auth result is cached
// and a second call does not need to hit the server (proven by stopping the
// server after the first call).
func TestAuthenticate_CacheHit(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)

	hta := newTestAuth(t, port, "k", "pap", "10m")

	// First call populates the cache.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("alice", "secret123")
	rec := httptest.NewRecorder()
	user, ok, err := hta.Authenticate(rec, req)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "alice", user.ID)

	// Stop the server; the cached result must still satisfy the second call.
	ln.Close()
	srv.Close()

	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.SetBasicAuth("alice", "secret123")
	rec2 := httptest.NewRecorder()
	user2, ok2, err2 := hta.Authenticate(rec2, req2)
	require.NoError(t, err2)
	assert.True(t, ok2)
	assert.Equal(t, "alice", user2.ID)
}

// TestAuthenticate_CacheFailureHit verifies that a failed auth result is also
// cached, so a second call with the same bad credentials is rejected without
// contacting the server.
func TestAuthenticate_CacheFailureHit(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)

	hta := newTestAuth(t, port, "k", "pap", "10m")

	// First call: wrong password, cached as false.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("alice", "wrong")
	rec := httptest.NewRecorder()
	_, ok, err := hta.Authenticate(rec, req)
	assert.False(t, ok)
	assert.NoError(t, err)

	// Stop the server; the cached false result must still reject.
	ln.Close()
	srv.Close()

	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.SetBasicAuth("alice", "wrong")
	rec2 := httptest.NewRecorder()
	_, ok2, err2 := hta.Authenticate(rec2, req2)
	assert.False(t, ok2)
	assert.NoError(t, err2)
	assert.Equal(t, http.StatusUnauthorized, rec2.Code)
}

// TestAuthenticate_CustomRealm verifies the realm propagates to the
// WWW-Authenticate header.
func TestAuthenticate_CustomRealm(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := newTestAuth(t, port, "k", "pap", "0s")
	hta.Realm = "Top Secret"
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	_, _, _ = hta.Authenticate(rec, req)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `realm="Top Secret"`)
}

// TestProvision_NoServers verifies Provision rejects an empty server list.
func TestProvision_NoServers(t *testing.T) {
	hta := &HTTPTacacsAuth{Secret: "k"}
	err := hta.Provision(caddy.Context{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no TACACS servers configured")
}

// TestProvision_NoSecret verifies Provision rejects an empty secret.
func TestProvision_NoSecret(t *testing.T) {
	hta := &HTTPTacacsAuth{Servers: []string{"127.0.0.1:49"}}
	err := hta.Provision(caddy.Context{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "secret")
}

// TestProvision_Defaults verifies Provision fills in the default timeout and
// cache TTL.
func TestProvision_Defaults(t *testing.T) {
	hta := &HTTPTacacsAuth{Servers: []string{"127.0.0.1:49"}, Secret: "k"}
	err := hta.Provision(caddy.Context{})
	require.NoError(t, err)
	assert.Equal(t, "3s", hta.Timeout)
	assert.Equal(t, "0s", hta.CacheTTL)
	assert.Nil(t, hta.cache)
}

// TestProvision_InvalidCacheTTL verifies Provision rejects a malformed
// cache_ttl.
func TestProvision_InvalidCacheTTL(t *testing.T) {
	hta := &HTTPTacacsAuth{
		Servers:  []string{"127.0.0.1:49"},
		Secret:   "k",
		CacheTTL: "not-a-duration",
	}
	err := hta.Provision(caddy.Context{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cache_ttl")
}

// TestProvision_InvalidServerFiltered verifies that invalid server addresses
// are filtered out, and Provision fails if none remain.
func TestProvision_InvalidServerFiltered(t *testing.T) {
	hta := &HTTPTacacsAuth{
		Servers: []string{"no-port", "also-no-port"},
		Secret:  "k",
	}
	err := hta.Provision(caddy.Context{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no valid TACACS servers")
}

// TestProvision_MixedServers verifies that valid servers survive filtering
// while invalid ones are dropped.
func TestProvision_MixedServers(t *testing.T) {
	hta := &HTTPTacacsAuth{
		Servers: []string{"no-port", "127.0.0.1:49", "also-bad"},
		Secret:  "k",
	}
	err := hta.Provision(caddy.Context{})
	require.NoError(t, err)
	assert.Equal(t, []string{"127.0.0.1:49"}, hta.Servers)
}

// TestIsValidServerAddr covers the address validator.
func TestIsValidServerAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:49", true},
		{"[::1]:49", true},
		{":49", false},         // no host
		{"127.0.0.1", false},   // no port
		{"host com:49", false}, // space in host
		{"example.com:49", true},
		{"", false},
		{"bad-format", false},
	}
	for _, c := range cases {
		t.Run(c.addr, func(t *testing.T) {
			assert.Equal(t, c.want, isValidServerAddr(c.addr))
		})
	}
}
