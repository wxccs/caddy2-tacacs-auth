package caddy2_tacacs_auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/wxccs/tacacs/client"
	"github.com/wxccs/tacacs/transport"
	"github.com/wxccs/tacacs/types"
)

// checkTacacsConcurrent performs concurrent TACACS+ authentication against configured servers
// Return values:
// - bool: whether authentication succeeded (returns true if any server authenticates successfully)
// - error: errors during authentication process (returns wrapped error if any server returns an error)
func (hta HTTPTacacsAuth) checkTacacsConcurrent(user, pass, remAddr string) (bool, error) {
	// Check server configuration
	if len(hta.Servers) == 0 {
		return false, errors.New("no TACACS servers configured")
	}

	// Determine authentication mode, default to PAP
	mode := hta.Mode
	if mode == "" {
		mode = "pap"
	}

	// Define authentication result structure and channel
	type result struct {
		server  string // server address
		success bool   // authentication success status
		err     error  // error message
	}
	resultsChan := make(chan result, len(hta.Servers)) // Buffered channel to avoid goroutine blocking
	var wg sync.WaitGroup                              // Wait group to wait for all authentication requests to complete

	// Set authentication timeout
	timeout := 3 * time.Second // Default 3 seconds
	if hta.Timeout != "" {
		t, err := time.ParseDuration(hta.Timeout)
		if err == nil {
			timeout = t
		}
	}

	// Create context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel() // Ensure context is cancelled when function returns

	// Authenticate against each server concurrently
	for _, server := range hta.Servers {
		wg.Add(1)
		go func(serverAddr string) {
			defer wg.Done()

			res := hta.authenticateServer(ctx, serverAddr, mode, user, pass, remAddr)
			resultsChan <- result{server: serverAddr, success: res.success, err: res.err}
		}(server)
	}

	// Close results channel after all authentication requests complete
	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	// Collect and process authentication results
	var hasError bool          // Flag indicating if any server returned an error
	var errorMessages []string // Collect server error messages

	for res := range resultsChan {
		// Return immediately on first successful authentication
		if res.success {
			return true, nil
		}
		// Collect server error messages
		if res.err != nil {
			hasError = true
			errorMessages = append(errorMessages, fmt.Sprintf("server %s: %v", res.server, res.err))
		}
	}

	// Return error if any server returned an error
	if hasError {
		return false, fmt.Errorf("TACACS authentication errors: %v", errorMessages)
	}

	// All servers failed authentication with no errors reported
	return false, nil
}

// authenOutcome is the result of a single-server authentication attempt.
type authenOutcome struct {
	success bool
	err     error
}

// authenticateServer dials one TACACS+ server and runs the configured authentication mode.
func (hta HTTPTacacsAuth) authenticateServer(ctx context.Context, serverAddr, mode, user, pass, remAddr string) authenOutcome {
	// Determine network type, default to IPv4
	network := "tcp4"
	// Auto-detect IPv6 addresses
	if ip := net.ParseIP(serverAddr); ip != nil && ip.To4() == nil {
		network = "tcp6"
	}
	// For host:port form, parse the host part to detect IPv6
	if host, _, err := net.SplitHostPort(serverAddr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			network = "tcp6"
		}
	}

	// Establish transport connection. DialContext honors ctx, so a cancelled
	// context aborts an in-flight dial; an established connection is not closed
	// when ctx is cancelled (Go standard library behavior).
	conn, err := transport.Dial(ctx, network, serverAddr, []byte(hta.Secret))
	if err != nil {
		return authenOutcome{err: fmt.Errorf("failed to dial server: %w", err)}
	}
	defer conn.Close() // Ensure transport connection is closed

	// Bound read/write time for the whole exchange. SetDeadline uses absolute
	// time, so recompute against the remaining timeout budget.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(3 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	cli, err := client.New(conn)
	if err != nil {
		return authenOutcome{err: fmt.Errorf("failed to create client: %w", err)}
	}

	// Perform authentication based on mode
	switch mode {
	case "pap":
		return hta.authenticatePAP(ctx, cli, user, pass, remAddr)
	case "ascii":
		return hta.authenticateASCII(ctx, cli, user, pass, remAddr)
	default:
		return authenOutcome{err: fmt.Errorf("unsupported authentication mode: %s", mode)}
	}
}

// authenticatePAP performs PAP authentication using the TACACS+ protocol
// PAP mode sends username and password in a single START, more efficient but less secure
func (hta HTTPTacacsAuth) authenticatePAP(ctx context.Context, cli *client.Client, user, password, remAddr string) authenOutcome {
	reply, err := cli.Authenticate(ctx, client.AuthenRequest{
		Action:  types.AuthenLogin,
		PrivLvl: types.PrivLevelUser,
		Type:    types.AuthenTypePAP,
		Service: types.AuthenServiceLogin,
		User:    user,
		RemAddr: remAddr,
		Data:    []byte(password),
	}, nil)
	if err != nil {
		return authenOutcome{err: fmt.Errorf("authentication request failed: %w", err)}
	}
	return authenOutcome{success: reply.Status == types.AuthenStatusPass}
}

// authenticateASCII performs ASCII authentication using the TACACS+ protocol
// ASCII mode sends username and password through interactive CONTINUE exchanges,
// more secure but less efficient. The contFn adapts to either GETUSER or GETPASS
// prompts so both legacy and modern server implementations are supported.
func (hta HTTPTacacsAuth) authenticateASCII(ctx context.Context, cli *client.Client, user, password, remAddr string) authenOutcome {
	reply, err := cli.Authenticate(ctx, client.AuthenRequest{
		Action:  types.AuthenLogin,
		PrivLvl: types.PrivLevelUser,
		Type:    types.AuthenTypeASCII,
		Service: types.AuthenServiceLogin,
		User:    user,
		RemAddr: remAddr,
	}, func(r client.AuthenReply) (string, error) {
		switch r.Status {
		case types.AuthenStatusGetUser:
			return user, nil
		case types.AuthenStatusGetPass:
			return password, nil
		default:
			return "", fmt.Errorf("unexpected non-terminal authentication status: %v", r.Status)
		}
	})
	if err != nil {
		return authenOutcome{err: fmt.Errorf("authentication request failed: %w", err)}
	}
	return authenOutcome{success: reply.Status == types.AuthenStatusPass}
}
