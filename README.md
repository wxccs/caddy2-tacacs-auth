# caddy2-tacacs-auth

TACACS+ Authentication Module for Caddy 2

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Installation](#installation)
- [Configuration](#configuration)
- [Examples](#examples)
- [Authentication Flow](#authentication-flow)
- [Limitations](#limitations)
- [Testing](#testing)
- [Contributing](#contributing)
- [License](#license)

---

## Overview

`caddy2-tacacs-auth` is a TACACS+ authentication module for **Caddy 2**.  
It authenticates HTTP requests against one or more TACACS+ servers, enabling centralized credential management while keeping configuration consistent with Caddy's built-in `basic_auth` directive.

This module is designed to be drop-in compatible with `basic_auth` usage patterns, making migration and configuration straightforward.

---

## Features

- Supports TACACS+ authentication with both PAP and ASCII modes
- Concurrent authentication against multiple TACACS+ servers
- Configurable timeout for authentication requests
- Automatic IPv4/IPv6 detection for server addresses
- Reports the real client IP as the NAC (`rem_addr`) to TACACS+, with trusted-proxy-aware `X-Forwarded-For` / `X-Real-IP` resolution
- Same configuration semantics as Caddy's `basic_auth`
- Seamless integration with Caddy's authentication chain
- Works with both **Caddyfile** and **JSON** configurations
- Detailed error reporting with server-specific information

---

## Installation

**Requirements:** Go 1.26+ and Caddy v2.10.2 (the version this module is built
and tested against).

Build Caddy with this module using **xcaddy**:

```bash
xcaddy build \
  --with github.com/wxccs/caddy2-tacacs-auth
```

Alternatively, include it manually in your Go build:

```go
require (
    github.com/wxccs/caddy2-tacacs-auth v0.1.0
)

replace github.com/wxccs/caddy2-tacacs-auth => ../path/to/local/caddy2-tacacs-auth
```

---

## Configuration

This module uses the same configuration syntax as `basic_auth`, with the following parameters:

| Parameter | Type     | Description                                                                                  |
| --------- | -------- | -------------------------------------------------------------------------------------------- |
| `servers` | list     | One or more TACACS+ server addresses (e.g., `192.0.2.10:49`).                                 |
| `secret`  | string   | Shared secret key used to authenticate to the TACACS+ server.                                |
| `mode`    | string   | Authentication mode: `pap` (default) or `ascii`.                                              |
| `timeout` | duration | Maximum time to wait for authentication responses. Default is 3 seconds.                     |
| `realm`   | string   | Optional realm name displayed in the authentication prompt.                                  |
| `cache_ttl` | duration | Time-to-live for authentication cache. Set to `0s` to disable caching (default: `0s`).        |
| `trusted_proxies` | list | CIDR ranges of trusted reverse proxies. When the direct peer is within one of these ranges, the real client IP is taken from `X-Forwarded-For` / `X-Real-IP` and reported to the TACACS+ server as the NAC (`rem_addr`). Otherwise the peer address is used and forwarding headers are ignored. |

Authentication logic:
- If any server returns a successful authentication, access is granted immediately
- If all servers respond but none authenticate successfully, access is denied
- If any server returns an error, access is denied with a detailed error message

## Authentication Cache

This module supports caching authentication results to improve performance and reduce load on TACACS+ servers. The cache uses a combination of username and password as the key, and stores the authentication result as a boolean value.

- Cache is disabled by default (`cache_ttl: 0s`)
- Cache items expire after the configured TTL
- Both successful and failed authentication attempts are cached
- Authentication will first check the cache before attempting to connect to TACACS+ servers
- Cache has no built-in capacity limit (entries are only limited by memory and TTL expiration)

### Example (Caddyfile)

```caddyfile
example.com {
    route /secure/* {
        tacacs_auth {
            servers 192.0.2.10:49 192.0.2.11:49
            secret  "sharedsecret"
            mode    pap
            realm   "Restricted Area"
            timeout 5s
            cache_ttl 10m
        }
        respond "Access granted via TACACS+ authentication!" 200
    }
}
```

### Example (JSON)

```json
{
  "apps": {
    "http": {
      "servers": {
        "srv0": {
          "listen": [":443"],
          "routes": [
            {
              "handle": [
                {
                  "handler": "subroute",
                  "routes": [
                    {
                      "handle": [
                        {
                          "handler": "authentication",
                          "providers": {
                            "tacacs_auth": {
                              "servers": ["192.0.2.10:49", "192.0.2.11:49"],
                              "secret": "sharedsecret",
                              "mode": "pap",
                              "realm": "Restricted Area",
                              "timeout": "5s",
                              "cache_ttl": "10m"
                            }
                          }
                        },
                        {
                          "handler": "static_response",
                          "body": "Access granted via TACACS+ authentication!",
                          "status_code": 200
                        }
                      ]
                    }
                  ]
                }
              ],
              "match": [
                {
                  "path": [
                    "/secure/*"
                  ]
                }
              ],
              "terminal": true
            }
          ]
        }
      }
    }
  }
}
```

---

## Examples

### Protect a backend application using TACACS+ authentication

```caddyfile
app.example.com {
    route /api/* {
        tacacs_auth {
            servers 10.0.0.1:49 10.0.0.2:49
            secret  "supersecret"
            mode    ascii
            timeout 3s
        }
        reverse_proxy localhost:8080
    }
}
```

### Use default PAP mode with multiple servers

```caddyfile
admin.example.com {
    tacacs_auth {
        servers tacacs1.example.org:49 tacacs2.example.org:49
        secret  "tacacs_secret"
    }
    file_server {
        root /var/www/admin
    }
}
```

---

## Authentication Flow

The module implements the following authentication flow:

1. Receives HTTP request with basic authentication credentials
2. Extracts username and password
3. Creates concurrent authentication requests to all configured TACACS+ servers
4. Automatically detects IPv4/IPv6 for each server address
5. Uses either PAP or ASCII authentication mode based on configuration
6. Handles responses according to the following priority rules:
   - If any server returns success, immediately grant access
   - If all servers respond but none authenticate successfully, deny access
   - If any server returns an error, deny access with aggregated error information

---

## Limitations

* No retry logic - each server is tried once per authentication request
* Does not support mapping TACACS+ attributes to Caddy context
* Does not support fallback authentication mechanisms
* Only supports username/password-based TACACS+ authentication
* Large or high-latency TACACS+ networks may introduce delays

---

## Testing

Unit tests run in-process (no external services) and cover the Caddyfile
parser, provisioning, the HTTP authenticator, caching, and NAC / trusted-proxy
resolution:

```bash
go test ./...
```

End-to-end integration tests run the module inside a real Caddy build (via
xcaddy) against a real, third-party TACACS+ server, orchestrated with docker
compose. They are guarded by the `integration` build tag and are skipped by a
normal `go test ./...`. See [`test/README.md`](test/README.md) for details:

```bash
./test/run.sh
```

---

## Contributing

Contributions are welcome!

1. Report bugs or suggest features via GitHub Issues
2. Submit pull requests with code and documentation
3. Ensure new features include test coverage and follow Go/Caddy best practices

---

## License

Licensed under the **MIT License**.
See the [LICENSE](LICENSE) file for full details.
