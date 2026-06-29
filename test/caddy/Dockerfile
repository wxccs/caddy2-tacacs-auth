# Build a Caddy binary that embeds the local caddy2-tacacs-auth module via
# xcaddy, then run it in a slim runtime image.
#
# The build context is the repository root (see docker-compose.yml) so the
# whole module source tree is available at /src for xcaddy's local replace.
FROM golang:1.26-bookworm AS builder

# Network configuration is passed in from the environment, never hardcoded.
# http_proxy / https_proxy are honored automatically by Docker for RUN steps
# when provided as build args. GOPROXY is applied only when supplied, so the
# Go default (proxy.golang.org,direct) is used otherwise.
ARG http_proxy
ARG https_proxy
ARG GOPROXY
ENV CGO_ENABLED=0

RUN if [ -n "$GOPROXY" ]; then go env -w GOPROXY="$GOPROXY"; fi \
    && go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest

WORKDIR /src
COPY . /src

# Pin Caddy to the same version the module requires (go.mod: caddy v2.10.2)
# and replace the published module path with the local checkout.
RUN xcaddy build v2.10.2 \
    --with github.com/wxccs/caddy2-tacacs-auth=/src \
    --output /caddy

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /caddy /usr/bin/caddy
COPY test/caddy/Caddyfile /etc/caddy/Caddyfile

EXPOSE 8080

CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
