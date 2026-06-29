package caddy2_tacacs_auth

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCheckTacacsConcurrent_PAPSuccess verifies a single PAP authentication
// against an in-memory TACACS+ server succeeds when the credentials match.
func TestCheckTacacsConcurrent_PAPSuccess(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := HTTPTacacsAuth{
		Servers: []string{serverAddr(port)},
		Secret:  "k",
		Mode:    "pap",
		Timeout: "3s",
	}
	ok, err := hta.checkTacacsConcurrent("alice", "secret123", "203.0.113.5")
	require.NoError(t, err)
	assert.True(t, ok)
}

// TestCheckTacacsConcurrent_PAPFail verifies that wrong credentials yield a
// clean false result without an error.
func TestCheckTacacsConcurrent_PAPFail(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := HTTPTacacsAuth{
		Servers: []string{serverAddr(port)},
		Secret:  "k",
		Mode:    "pap",
		Timeout: "3s",
	}
	ok, err := hta.checkTacacsConcurrent("alice", "wrong", "203.0.113.5")
	require.NoError(t, err)
	assert.False(t, ok)
}

// TestCheckTacacsConcurrent_PAPMultiServerSuccess verifies that with multiple
// servers, success from any one is sufficient.
func TestCheckTacacsConcurrent_PAPMultiServerSuccess(t *testing.T) {
	srv1, ln1, port1 := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln1.Close()
	defer srv1.Close()
	srv2, ln2, port2 := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln2.Close()
	defer srv2.Close()

	hta := HTTPTacacsAuth{
		Servers: []string{serverAddr(port1), serverAddr(port2)},
		Secret:  "k",
		Mode:    "pap",
		Timeout: "3s",
	}
	ok, err := hta.checkTacacsConcurrent("alice", "secret123", "203.0.113.5")
	require.NoError(t, err)
	assert.True(t, ok)
}

// TestCheckTacacsConcurrent_PAPMultiServerAllFail verifies that when every
// server rejects the credentials, the result is false with no error.
func TestCheckTacacsConcurrent_PAPMultiServerAllFail(t *testing.T) {
	srv1, ln1, port1 := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln1.Close()
	defer srv1.Close()
	srv2, ln2, port2 := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln2.Close()
	defer srv2.Close()

	hta := HTTPTacacsAuth{
		Servers: []string{serverAddr(port1), serverAddr(port2)},
		Secret:  "k",
		Mode:    "pap",
		Timeout: "3s",
	}
	ok, err := hta.checkTacacsConcurrent("alice", "wrong", "203.0.113.5")
	require.NoError(t, err)
	assert.False(t, ok)
}

// TestCheckTacacsConcurrent_ASCIISuccess verifies ASCII interactive
// authentication against a server that issues a GETPASS prompt.
func TestCheckTacacsConcurrent_ASCIISuccess(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"bob": "hunter2"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := HTTPTacacsAuth{
		Servers: []string{serverAddr(port)},
		Secret:  "k",
		Mode:    "ascii",
		Timeout: "3s",
	}
	ok, err := hta.checkTacacsConcurrent("bob", "hunter2", "203.0.113.5")
	require.NoError(t, err)
	assert.True(t, ok)
}

// TestCheckTacacsConcurrent_ASCIIFail verifies ASCII auth with wrong password.
func TestCheckTacacsConcurrent_ASCIIFail(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"bob": "hunter2"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := HTTPTacacsAuth{
		Servers: []string{serverAddr(port)},
		Secret:  "k",
		Mode:    "ascii",
		Timeout: "3s",
	}
	ok, err := hta.checkTacacsConcurrent("bob", "wrong", "203.0.113.5")
	require.NoError(t, err)
	assert.False(t, ok)
}

// TestCheckTacacsConcurrent_SecretMismatch verifies that a shared-secret
// mismatch produces an error rather than a silent failure.
func TestCheckTacacsConcurrent_SecretMismatch(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("right"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := HTTPTacacsAuth{
		Servers: []string{serverAddr(port)},
		Secret:  "wrong",
		Mode:    "pap",
		Timeout: "3s",
	}
	ok, err := hta.checkTacacsConcurrent("alice", "secret123", "203.0.113.5")
	assert.False(t, ok)
	require.Error(t, err)
}

// TestCheckTacacsConcurrent_Timeout verifies that a slow server triggers the
// configured timeout and returns an error.
func TestCheckTacacsConcurrent_Timeout(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 500*time.Millisecond)
	defer ln.Close()
	defer srv.Close()

	hta := HTTPTacacsAuth{
		Servers: []string{serverAddr(port)},
		Secret:  "k",
		Mode:    "pap",
		Timeout: "200ms",
	}
	ok, err := hta.checkTacacsConcurrent("alice", "secret123", "203.0.113.5")
	assert.False(t, ok)
	require.Error(t, err)
}

// TestCheckTacacsConcurrent_EmptyServers verifies the guard clause.
func TestCheckTacacsConcurrent_EmptyServers(t *testing.T) {
	hta := HTTPTacacsAuth{
		Servers: nil,
		Secret:  "k",
		Mode:    "pap",
		Timeout: "3s",
	}
	ok, err := hta.checkTacacsConcurrent("alice", "secret123", "203.0.113.5")
	assert.False(t, ok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no TACACS servers configured")
}

// TestCheckTacacsConcurrent_UnsupportedMode verifies that an unknown mode
// surfaces as an error.
func TestCheckTacacsConcurrent_UnsupportedMode(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := HTTPTacacsAuth{
		Servers: []string{serverAddr(port)},
		Secret:  "k",
		Mode:    "chap",
		Timeout: "3s",
	}
	ok, err := hta.checkTacacsConcurrent("alice", "secret123", "203.0.113.5")
	assert.False(t, ok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported authentication mode")
}

// TestCheckTacacsConcurrent_DefaultMode verifies that an empty Mode defaults
// to PAP.
func TestCheckTacacsConcurrent_DefaultMode(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := HTTPTacacsAuth{
		Servers: []string{serverAddr(port)},
		Secret:  "k",
		Mode:    "",
		Timeout: "3s",
	}
	ok, err := hta.checkTacacsConcurrent("alice", "secret123", "203.0.113.5")
	require.NoError(t, err)
	assert.True(t, ok)
}

// TestCheckTacacsConcurrent_DefaultTimeout verifies that an empty Timeout
// falls back to the 3s default.
func TestCheckTacacsConcurrent_DefaultTimeout(t *testing.T) {
	srv, ln, port := startTestServer(t, []byte("k"), map[string]string{"alice": "secret123"}, 0)
	defer ln.Close()
	defer srv.Close()

	hta := HTTPTacacsAuth{
		Servers: []string{serverAddr(port)},
		Secret:  "k",
		Mode:    "pap",
		Timeout: "",
	}
	ok, err := hta.checkTacacsConcurrent("alice", "secret123", "203.0.113.5")
	require.NoError(t, err)
	assert.True(t, ok)
}

// serverAddr formats a port as a 127.0.0.1:port address.
func serverAddr(port int) string {
	return "127.0.0.1:" + strconv.Itoa(port)
}
