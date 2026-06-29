package caddy2_tacacs_auth

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/wxccs/tacacs/server"
	"github.com/wxccs/tacacs/transport"
	"github.com/wxccs/tacacs/types"
)

// testHandler is an in-memory TACACS+ AAA handler for tests.
// It supports PAP (password in START.Data) and ASCII (START.User + CONTINUE
// carrying the password) authentication. An optional delay simulates a slow
// server for timeout tests. The most recent START.RemAddr seen is recorded so
// tests can assert the NAC address propagated correctly.
type testHandler struct {
	users map[string]string
	delay time.Duration

	mu          sync.Mutex
	lastRemAddr string
}

func (h *testHandler) Authenticate(ctx context.Context, ac server.AuthenContext, cont *server.AuthenContinue) (server.AuthenDecision, error) {
	h.mu.Lock()
	h.lastRemAddr = ac.Start.RemAddr
	h.mu.Unlock()

	if h.delay > 0 {
		select {
		case <-time.After(h.delay):
		case <-ctx.Done():
			return server.AuthenDecision{Status: types.AuthenStatusError}, ctx.Err()
		}
	}

	if ac.Start.Type == types.AuthenTypePAP {
		if h.users[ac.Start.User] == string(ac.Start.Data) {
			return server.AuthenDecision{Status: types.AuthenStatusPass}, nil
		}
		return server.AuthenDecision{Status: types.AuthenStatusFail, ServerMsg: "bad credentials"}, nil
	}

	// ASCII: START carries User; solicit the password via GETPASS.
	if cont == nil {
		return server.AuthenDecision{Status: types.AuthenStatusGetPass, ServerMsg: "Password:"}, nil
	}
	if h.users[ac.Start.User] == cont.UserMsg {
		return server.AuthenDecision{Status: types.AuthenStatusPass}, nil
	}
	return server.AuthenDecision{Status: types.AuthenStatusFail, ServerMsg: "bad credentials"}, nil
}

func (h *testHandler) Authorize(context.Context, server.AuthorContext) (server.AuthorDecision, error) {
	return server.AuthorDecision{Status: types.AuthorStatusFail}, nil
}

func (h *testHandler) Account(context.Context, server.AcctContext) (server.AcctDecision, error) {
	return server.AcctDecision{Status: types.AcctStatusSuccess}, nil
}

// startTestServer starts an in-memory TACACS+ server on a random local port.
// Returns the server (call Close to stop the sweeper), the listener (close to
// stop accepting), and the bound port.
func startTestServer(t *testing.T, secret []byte, users map[string]string, delay time.Duration) (*server.Server, net.Listener, int) {
	t.Helper()
	srv, ln, port, _ := startTestServerH(t, secret, users, delay)
	return srv, ln, port
}

// startTestServerH is like startTestServer but also returns the testHandler so
// tests can inspect captured request fields (e.g. the NAC RemAddr).
func startTestServerH(t *testing.T, secret []byte, users map[string]string, delay time.Duration) (*server.Server, net.Listener, int, *testHandler) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	h := &testHandler{users: users, delay: delay}
	srv := server.New(server.Config{
		Handler: h,
		Secret:  secret,
		Mode:    transport.ModeLegacy,
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conn := transport.Accept(c, transport.ModeLegacy, secret)
			go func() { _ = srv.ServeConn(context.Background(), conn) }()
		}
	}()
	return srv, ln, ln.Addr().(*net.TCPAddr).Port, h
}

// remAddr returns the last RemAddr captured by the handler.
func (h *testHandler) remAddr() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastRemAddr
}
