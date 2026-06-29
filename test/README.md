# Integration tests

End-to-end tests that run the **real** Caddy module against a **real,
third-party** TACACS+ server, wired together with docker compose.

```
+-----------+   HTTP basic auth    +--------------------------+   TACACS+ (49)   +--------------------------+
| go test   | -------------------> | caddy (module via xcaddy |                  | tac_plus (Marc Huber,    |
| (host)    |   localhost:38080    | ), listening on :8080    | ---------------> | dchidell/docker-tacacs)  |
+-----------+                      +--------------------------+                  +--------------------------+
```

- **TACACS+ server**: a third-party server image (`dchidell/docker-tacacs`,
  Marc Huber `tac_plus`) configured via `tacacs/tac_plus.cfg` - an independent
  implementation, so these tests exercise real protocol interop, not just the
  in-process server used by the unit tests.
- **Caddy**: built from this repository with [`xcaddy`](https://github.com/caddyserver/xcaddy),
  embedding the local module source (no published version required).
- **Driver**: Go tests guarded by the `integration` build tag, run on the host.

## Running

One command (build, test, teardown):

```bash
./test/run.sh
```

Or manually:

```bash
docker compose -f test/docker-compose.yml up -d --build
go test -tags integration -count=1 -v ./test
docker compose -f test/docker-compose.yml down -v
```

A normal `go test ./...` skips these tests (the `integration` tag is not set).

## Network / proxy configuration

Image builds (Go module downloads and `apt-get`) need network access. Nothing
is hardcoded; supply settings via the environment only when your network
requires them:

- `HTTP_PROXY` / `HTTPS_PROXY` - forwarded to the Caddy image build as build args.
- `GOPROXY` - forwarded to the Go toolchain during the build (for example a
  regional module mirror). When unset, Go's default (`proxy.golang.org,direct`)
  is used.

```bash
HTTP_PROXY=http://proxy.example:1080 \
HTTPS_PROXY=http://proxy.example:1080 \
GOPROXY=https://proxy.golang.org,direct \
  ./test/run.sh
```

Docker image pulls follow the Docker daemon's own proxy configuration.

## Environment variables

| Variable                   | Default                  | Purpose                                   |
|----------------------------|--------------------------|-------------------------------------------|
| `CADDY_URL`                | `http://localhost:38080` | Base URL of the Caddy under test.         |
| `CADDY_HOST_PORT`          | `38080`                  | Host port published for Caddy (compose).  |
| `HTTP_PROXY` / `HTTPS_PROXY` | (none)                 | Proxy for image builds, if needed.        |
| `GOPROXY`                  | (Go default)             | Go module proxy for the build, if needed. |

## Test users (tac_plus.cfg)

| User  | Password    | Modes        |
|-------|-------------|--------------|
| alice | `secret123` | PAP + ASCII  |
| bob   | `hunter2`   | PAP + ASCII  |

## Coverage

| Route (Caddyfile)  | Test                                          | Asserts                                              |
|--------------------|-----------------------------------------------|------------------------------------------------------|
| `/pap/*`           | `TestPAP_Success`                             | valid PAP creds -> 200                               |
| `/pap/*`           | `TestPAP_WrongPassword`                       | bad password -> 401                                  |
| `/pap/*`           | `TestPAP_UnknownUser`                         | unknown user -> 401                                  |
| `/pap/*`           | `TestPAP_MissingCredentials`                  | no creds -> 401 + `WWW-Authenticate` realm           |
| `/ascii/*`         | `TestASCII_Success`                           | valid ASCII creds -> 200                             |
| `/ascii/*`         | `TestASCII_WrongPassword`                     | bad password -> 401                                  |
| `/cache/*`         | `TestCache_RepeatedRequests`                  | repeated auth (cache hit) -> 200                     |
| `/failover/*`      | `TestFailover_FirstServerDown`                | dead first server, live second -> 200                |
| `/failover/*`      | `TestFailover_WrongPasswordSurfacesDialError` | dead server + bad password -> 500 (error aggregation)|
| `/proxy/*`         | `TestTrustedProxy_WithXFF`                    | trusted proxy + XFF NAC -> 200                       |
| `/proxy/*`         | `TestTrustedProxy_WrongPasswordWithXFF`       | trusted proxy + XFF, bad password -> 401             |
