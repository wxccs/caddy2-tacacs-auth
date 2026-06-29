//go:build integration

package integration

import (
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// baseURL is the address of the Caddy instance under test. The docker-compose
// environment publishes Caddy on localhost:38080; override with CADDY_URL.
var baseURL = envOr("CADDY_URL", "http://localhost:38080")

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// TestMain waits for the Caddy health endpoint before running the suite so
// the tests do not race the container startup.
func TestMain(m *testing.M) {
	if err := waitForHealth(90 * time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "environment not ready: %v\n", err)
		fmt.Fprintf(os.Stderr, "did you run `docker compose -f test/docker-compose.yml up -d --build`?\n")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// waitForHealth polls GET /health until it returns 200 or the deadline passes.
func waitForHealth(timeout time.Duration) error {
	client := &http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(baseURL + "/health")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			lastErr = fmt.Errorf("health returned %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(time.Second)
	}
	return lastErr
}

// doRequest issues a GET to path with optional basic auth and extra headers.
func doRequest(t *testing.T, path, user, pass string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
	require.NoError(t, err)
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err)
	return resp
}

// ---- PAP ----

func TestPAP_Success(t *testing.T) {
	resp := doRequest(t, "/pap/x", "alice", "secret123", nil)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestPAP_WrongPassword(t *testing.T) {
	resp := doRequest(t, "/pap/x", "alice", "nope", nil)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestPAP_UnknownUser(t *testing.T) {
	resp := doRequest(t, "/pap/x", "ghost", "whatever", nil)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestPAP_MissingCredentials(t *testing.T) {
	resp := doRequest(t, "/pap/x", "", "", nil)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "Basic")
	assert.Contains(t, resp.Header.Get("WWW-Authenticate"), `realm="PAP Area"`)
}

// ---- ASCII ----

func TestASCII_Success(t *testing.T) {
	resp := doRequest(t, "/ascii/x", "bob", "hunter2", nil)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestASCII_WrongPassword(t *testing.T) {
	resp := doRequest(t, "/ascii/x", "bob", "nope", nil)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

// ---- Cache ----

func TestCache_RepeatedRequests(t *testing.T) {
	// Two successive successful requests; the second should be served from the
	// module's cache. Both must succeed.
	for i := 0; i < 2; i++ {
		resp := doRequest(t, "/cache/x", "alice", "secret123", nil)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "request %d", i)
		_ = resp.Body.Close()
	}
}

// ---- Failover ----

func TestFailover_FirstServerDown(t *testing.T) {
	// The first configured server has no TACACS+ listener; the module must
	// still authenticate against the second (live) server.
	resp := doRequest(t, "/failover/x", "alice", "secret123", nil)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestFailover_WrongPasswordSurfacesDialError(t *testing.T) {
	// The failover pool includes a dead server (caddy:49, no TACACS+ listener).
	// With wrong credentials, the live server replies FAIL while the dead one
	// produces a dial error. Per the module's documented semantics ("if any
	// server returns an error, deny with an aggregated error"), this surfaces
	// as 500 rather than 401 - the dial error dominates the clean FAIL.
	resp := doRequest(t, "/failover/x", "alice", "nope", nil)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
}

// ---- Trusted proxies / NAC propagation ----

func TestTrustedProxy_WithXFF(t *testing.T) {
	// With trusted_proxies covering all sources, X-Forwarded-For becomes the
	// NAC (rem_addr). Authentication must still succeed.
	resp := doRequest(t, "/proxy/x", "alice", "secret123", map[string]string{
		"X-Forwarded-For": "203.0.113.42",
	})
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestTrustedProxy_WrongPasswordWithXFF(t *testing.T) {
	resp := doRequest(t, "/proxy/x", "alice", "nope", map[string]string{
		"X-Forwarded-For": "203.0.113.42",
	})
	defer resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}
