// Package integration holds the end-to-end tests for caddy2-tacacs-auth.
//
// These tests run a real Caddy (built with this module) against a real
// third-party TACACS+ server (Shrubbery tac_plus) via docker compose. They are
// guarded by the "integration" build tag and are skipped by a normal
// `go test ./...`. Run them with:
//
//	./test/run.sh
//
// or manually:
//
//	docker compose -f test/docker-compose.yml up -d --build
//	go test -tags integration -count=1 ./test
//	docker compose -f test/docker-compose.yml down -v
package integration
