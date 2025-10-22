package caddy2_tacacs_auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	tq "github.com/facebookincubator/tacquito"
)

// checkTacacsConcurrent performs concurrent TACACS+ authentication against configured servers
// Return values:
// - bool: whether authentication succeeded (returns true if any server authenticates successfully)
// - error: errors during authentication process (returns wrapped error if any server returns an error)
func (hta HTTPTacacsAuth) checkTacacsConcurrent(user, pass string) (bool, error) {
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

			// Determine network type, default to IPv4
			network := "tcp4"
			// Auto-detect IPv6 addresses
			if ip := net.ParseIP(serverAddr); ip != nil && ip.To4() == nil {
				network = "tcp6"
			}

			// Create TACACS+ client
			client, err := tq.NewClient(tq.SetClientDialer(network, serverAddr, []byte(hta.Secret)))
			if err != nil {
				resultsChan <- result{server: serverAddr, success: false, err: fmt.Errorf("failed to create client: %w", err)}
				return
			}
			defer client.Close() // Ensure client connection is closed

			// Perform authentication based on mode
			success := false
			switch mode {
			case "pap":
				success, err = hta.authenticatePAP(ctx, client, user, pass)
			case "ascii":
				success, err = hta.authenticateASCII(ctx, client, user, pass)
			default:
				err = fmt.Errorf("unsupported authentication mode: %s", mode)
			}

			// Send authentication result to channel
			resultsChan <- result{server: serverAddr, success: success, err: err}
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

// authenticatePAP performs PAP authentication using the TACACS+ protocol
// PAP mode sends username and password in a single request, more efficient but less secure
func (hta HTTPTacacsAuth) authenticatePAP(ctx context.Context, client *tq.Client, user, password string) (bool, error) {
	// Build PAP authentication request packet
	req := tq.NewPacket(
		tq.SetPacketHeader(
			tq.NewHeader(
				tq.SetHeaderVersion(tq.Version{MajorVersion: tq.MajorVersion, MinorVersion: tq.MinorVersionOne}),
				tq.SetHeaderType(tq.Authenticate),
				tq.SetHeaderRandomSessionID(), // Generate random session ID
			),
		),
		tq.SetPacketBodyUnsafe(
			tq.NewAuthenStart(
				tq.SetAuthenStartType(tq.AuthenTypePAP),        // Set authentication type to PAP
				tq.SetAuthenStartAction(tq.AuthenActionLogin),  // Set action to login
				tq.SetAuthenStartPrivLvl(tq.PrivLvl(1)),        // Set privilege level to 1
				tq.SetAuthenStartUser(tq.AuthenUser(user)),     // Set username
				tq.SetAuthenStartData(tq.AuthenData(password)), // Set password
			),
		),
	)

	// Send authentication request
	resp, err := client.Send(req)
	if err != nil {
		return false, fmt.Errorf("authentication request failed: %w", err)
	}

	// Parse and check response
	var body tq.AuthenReply
	if err := tq.Unmarshal(resp.Body, &body); err != nil {
		return false, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	// Determine if authentication succeeded based on response status
	return body.Status == tq.AuthenStatusPass, nil
}

// authenticateASCII performs ASCII authentication using the TACACS+ protocol
// ASCII mode sends username and password through multiple interactions, more secure but less efficient
func (hta HTTPTacacsAuth) authenticateASCII(ctx context.Context, client *tq.Client, user, password string) (bool, error) {
	// 1. Send initial authentication request, specifying ASCII authentication method
	req := tq.NewPacket(
		tq.SetPacketHeader(
			tq.NewHeader(
				tq.SetHeaderVersion(tq.Version{MajorVersion: tq.MajorVersion, MinorVersion: tq.MinorVersionDefault}),
				tq.SetHeaderType(tq.Authenticate),
				tq.SetHeaderRandomSessionID(),
			),
		),
		tq.SetPacketBodyUnsafe(
			tq.NewAuthenStart(
				tq.SetAuthenStartType(tq.AuthenTypeASCII), // Set authentication type to ASCII
				tq.SetAuthenStartAction(tq.AuthenActionLogin),
				tq.SetAuthenStartPrivLvl(tq.PrivLvl(1)),
			),
		),
	)

	// Send initial request
	resp, err := client.Send(req)
	if err != nil {
		return false, fmt.Errorf("initial authentication request failed: %w", err)
	}

	// 2. Receive server response, confirm need to send username
	var body tq.AuthenReply
	if err := tq.Unmarshal(resp.Body, &body); err != nil {
		return false, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	// Check if server is requesting username
	if body.Status != tq.AuthenStatusGetUser {
		return false, fmt.Errorf("unexpected response status: %v", body.Status)
	}

	// 3. Send username
	usernameReq := tq.NewPacket(
		tq.SetPacketHeader(
			tq.NewHeader(
				tq.SetHeaderVersion(tq.Version{MajorVersion: tq.MajorVersion, MinorVersion: tq.MinorVersionDefault}),
				tq.SetHeaderType(tq.Authenticate),
				tq.SetHeaderSessionID(resp.Header.SessionID), // Use the same session ID
				tq.SetHeaderSeqNo(3),                         // Increment sequence number
			),
		),
		tq.SetPacketBodyUnsafe(
			tq.NewAuthenContinue(
				tq.SetAuthenContinueUserMessage(tq.AuthenUserMessage(user)),
			),
		),
	)

	resp, err = client.Send(usernameReq)
	if err != nil {
		return false, fmt.Errorf("username response failed: %w", err)
	}

	// 4. Receive server response, confirm need to send password
	if err := tq.Unmarshal(resp.Body, &body); err != nil {
		return false, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	// Check if server is requesting password
	if body.Status != tq.AuthenStatusGetPass {
		return false, fmt.Errorf("unexpected response status: %v", body.Status)
	}

	// 5. Send password
	passwordReq := tq.NewPacket(
		tq.SetPacketHeader(
			tq.NewHeader(
				tq.SetHeaderVersion(tq.Version{MajorVersion: tq.MajorVersion, MinorVersion: tq.MinorVersionDefault}),
				tq.SetHeaderType(tq.Authenticate),
				tq.SetHeaderSessionID(resp.Header.SessionID), // Use the same session ID
				tq.SetHeaderSeqNo(5),                         // Increment sequence number
			),
		),
		tq.SetPacketBodyUnsafe(
			tq.NewAuthenContinue(
				tq.SetAuthenContinueUserMessage(tq.AuthenUserMessage(password)),
			),
		),
	)

	resp, err = client.Send(passwordReq)
	if err != nil {
		return false, fmt.Errorf("password response failed: %w", err)
	}

	// 6. Receive and parse final authentication result
	if err := tq.Unmarshal(resp.Body, &body); err != nil {
		return false, fmt.Errorf("failed to unmarshal final response: %w", err)
	}

	// Check if authentication succeeded
	return body.Status == tq.AuthenStatusPass, nil
}
