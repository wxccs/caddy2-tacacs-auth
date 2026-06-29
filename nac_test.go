package caddy2_tacacs_auth

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// newTrustedNets parses CIDR strings into the unexported trustedNets form for
// direct construction of an HTTPTacacsAuth in tests.
func newTrustedNets(t *testing.T, cidrs ...string) []*net.IPNet {
	t.Helper()
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		require.NoError(t, err)
		nets = append(nets, n)
	}
	return nets
}

// TestClientNAC_DirectPeer verifies that with no trusted proxies the NAC is the
// direct peer host from RemoteAddr (port stripped), and forwarding headers are
// ignored.
func TestClientNAC_DirectPeer(t *testing.T) {
	hta := HTTPTacacsAuth{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.7:54321"
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	assert.Equal(t, "198.51.100.7", hta.clientNAC(req))
}

// TestClientNAC_UntrustedPeerIgnoresXFF verifies that a peer outside the
// trusted_proxies range cannot spoof the NAC via X-Forwarded-For.
func TestClientNAC_UntrustedPeerIgnoresXFF(t *testing.T) {
	hta := HTTPTacacsAuth{trustedNets: newTrustedNets(t, "10.0.0.0/8")}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.7:54321" // not in 10.0.0.0/8
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	assert.Equal(t, "198.51.100.7", hta.clientNAC(req))
}

// TestClientNAC_TrustedPeerUsesXFF verifies that when the peer is a trusted
// proxy, the real client IP is taken from X-Forwarded-For.
func TestClientNAC_TrustedPeerUsesXFF(t *testing.T) {
	hta := HTTPTacacsAuth{trustedNets: newTrustedNets(t, "10.0.0.0/8")}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.1.2.3:443"
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	assert.Equal(t, "203.0.113.99", hta.clientNAC(req))
}

// TestClientNAC_XFFChainSkipsTrustedHops verifies right-to-left traversal that
// skips trusted-proxy hops and returns the first untrusted client IP.
func TestClientNAC_XFFChainSkipsTrustedHops(t *testing.T) {
	hta := HTTPTacacsAuth{trustedNets: newTrustedNets(t, "10.0.0.0/8")}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.1.2.3:443"
	// client -> edge(10.x) -> internal(10.x) -> us
	req.Header.Set("X-Forwarded-For", "203.0.113.99, 10.9.9.9, 10.8.8.8")
	assert.Equal(t, "203.0.113.99", hta.clientNAC(req))
}

// TestClientNAC_XFFAllTrustedFallsBackToPeer verifies that if every XFF hop is
// trusted and there is no X-Real-IP, the peer address is used.
func TestClientNAC_XFFAllTrustedFallsBackToPeer(t *testing.T) {
	hta := HTTPTacacsAuth{trustedNets: newTrustedNets(t, "10.0.0.0/8")}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.1.2.3:443"
	req.Header.Set("X-Forwarded-For", "10.9.9.9, 10.8.8.8")
	assert.Equal(t, "10.1.2.3", hta.clientNAC(req))
}

// TestClientNAC_TrustedPeerUsesXRealIP verifies the X-Real-IP fallback when no
// X-Forwarded-For is present.
func TestClientNAC_TrustedPeerUsesXRealIP(t *testing.T) {
	hta := HTTPTacacsAuth{trustedNets: newTrustedNets(t, "10.0.0.0/8")}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.1.2.3:443"
	req.Header.Set("X-Real-IP", "203.0.113.50")
	assert.Equal(t, "203.0.113.50", hta.clientNAC(req))
}

// TestClientNAC_IPv6Peer verifies IPv6 peer parsing.
func TestClientNAC_IPv6Peer(t *testing.T) {
	hta := HTTPTacacsAuth{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "[2001:db8::1]:54321"
	assert.Equal(t, "2001:db8::1", hta.clientNAC(req))
}

// TestAuthenticate_PropagatesNAC verifies end-to-end that the direct peer IP
// reaches the TACACS+ server as the START RemAddr.
func TestAuthenticate_PropagatesNAC(t *testing.T) {
	srv, ln, port, h := startTestServerH(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := HTTPTacacsAuth{
		Servers:  []string{serverAddr(port)},
		Secret:   "k",
		Mode:     "pap",
		Timeout:  "3s",
		CacheTTL: "0s",
		logger:   zap.NewNop(),
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.7:33333"
	req.SetBasicAuth("alice", "secret123")
	rec := httptest.NewRecorder()
	_, ok, err := hta.Authenticate(rec, req)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "198.51.100.7", h.remAddr())
}

// TestAuthenticate_PropagatesNACViaTrustedProxy verifies that with a trusted
// proxy, the forwarded client IP reaches the TACACS+ server as RemAddr.
func TestAuthenticate_PropagatesNACViaTrustedProxy(t *testing.T) {
	srv, ln, port, h := startTestServerH(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := HTTPTacacsAuth{
		Servers:     []string{serverAddr(port)},
		Secret:      "k",
		Mode:        "pap",
		Timeout:     "3s",
		CacheTTL:    "0s",
		trustedNets: newTrustedNets(t, "127.0.0.0/8"),
		logger:      zap.NewNop(),
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:33333" // trusted proxy
	req.Header.Set("X-Forwarded-For", "203.0.113.42")
	req.SetBasicAuth("alice", "secret123")
	rec := httptest.NewRecorder()
	_, ok, err := hta.Authenticate(rec, req)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "203.0.113.42", h.remAddr())
}

// TestProvision_ParsesTrustedProxies verifies that Provision parses CIDR
// ranges into trustedNets.
func TestProvision_ParsesTrustedProxies(t *testing.T) {
	hta := &HTTPTacacsAuth{
		Servers:        []string{"127.0.0.1:49"},
		Secret:         "k",
		TrustedProxies: []string{"10.0.0.0/8", "192.168.0.0/16"},
	}
	err := hta.Provision(caddy.Context{})
	require.NoError(t, err)
	require.Len(t, hta.trustedNets, 2)
	assert.True(t, hta.isTrustedProxy(net.ParseIP("10.5.5.5")))
	assert.True(t, hta.isTrustedProxy(net.ParseIP("192.168.1.1")))
	assert.False(t, hta.isTrustedProxy(net.ParseIP("203.0.113.1")))
}

// TestProvision_InvalidTrustedProxy verifies that a malformed CIDR fails
// provisioning.
func TestProvision_InvalidTrustedProxy(t *testing.T) {
	hta := &HTTPTacacsAuth{
		Servers:        []string{"127.0.0.1:49"},
		Secret:         "k",
		TrustedProxies: []string{"not-a-cidr"},
	}
	err := hta.Provision(caddy.Context{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trusted_proxies")
}

// TestParseCaddyfile_TrustedProxies verifies the trusted_proxies directive
// parses a CIDR list.
func TestParseCaddyfile_TrustedProxies(t *testing.T) {
	cfg, err := parseCaddyfileTokens(t, `
		servers 192.0.2.10:49
		secret sharedsecret
		trusted_proxies 10.0.0.0/8 192.168.0.0/16
	`)
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.0/8", "192.168.0.0/16"}, cfg.TrustedProxies)
}

// TestParseCaddyfile_InvalidTrustedProxies verifies a malformed CIDR fails
// Caddyfile parsing.
func TestParseCaddyfile_InvalidTrustedProxies(t *testing.T) {
	_, err := parseCaddyfileTokens(t, `
		servers 192.0.2.10:49
		secret sharedsecret
		trusted_proxies not-a-cidr
	`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trusted_proxies")
}
