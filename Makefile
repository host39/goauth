.PHONY: help install generate update upgrade dev build check ci clean migrate migration createuser kill e2e test

-include .env
-include .env.test

MIGRATIONS_DIR := src/db/migrations
MSG ?=

help:
	@echo "Targets:"
	@echo "  install      Download Go module dependencies"
	@echo "  generate     Generate Ent client from src/db/schema"
	@echo "  update       Refresh module dependencies within go.mod constraints"
	@echo "  upgrade      Upgrade module dependencies to latest"
	@echo "  dev          install, migrate, bootstrap admin, run API server (foreground)"
	@echo "  kill         Kill the API server (PORT from .env)"
	@echo "  build        Build bin/goauth"
	@echo "  migrate      Apply database migrations (.env)"
	@echo "  migration    Scaffold a new migration pair (MSG=name)"
	@echo "  createuser   Create an administrator (CREATEUSER_* from .env)"
	@echo "  e2e          Migrate, bootstrap admin, run Bruno stack (.env.bruno)"
	@echo "  test         Run tests against the test database (.env.test)"
	@echo "  check          tidy, generate, format, vet, and test"
	@echo "  ci           Check-only: format diff, vet, and test"
	@echo "  clean        Remove build artifacts"

install:
	go mod download

generate:
	go generate ./src/db

update:
	go get ./...
	go mod tidy

upgrade:
	go get -u ./...
	go mod tidy

dev: install createuser kill
	go run ./src/cmd/goauth

kill:
	fuser -k $(PORT)/tcp 2>/dev/null || true

build:
	go build -o bin/goauth ./src/cmd/goauth

migrate:
	ENV_GOAUTH=$(abspath .env) go run ./src/cmd/migrate

createuser: migrate
	go run ./src/cmd/createuser

e2e:
	@test -f .env.bruno || (echo 'copy .env.bruno.example to .env.bruno' >&2; exit 1)
	ENV_GOAUTH=$(abspath .env.bruno) go run ./src/cmd/migrate
	ENV_GOAUTH=$(abspath .env.bruno) go run ./src/cmd/createuser
	ENV_GOAUTH=$(abspath .env.bruno) go run ./src/cmd/goauth

test:
	ENV_GOAUTH=$(abspath .env.test) go run ./src/cmd/migrate
	ENV_GOAUTH=$(abspath .env.test) go test ./...

migration:
	@if [ -z "$(strip $(MSG))" ]; then \
		echo 'MSG is required, e.g. make migration MSG=add_users' >&2; \
		exit 1; \
	fi
	@next=$$(printf '%06d' $$(($$(ls "$(MIGRATIONS_DIR)"/*.up.sql 2>/dev/null | wc -l) + 1))); \
	base="$(MIGRATIONS_DIR)/$${next}_$(MSG)"; \
	touch "$${base}.up.sql" "$${base}.down.sql"; \
	echo "created $${base}.up.sql and $${base}.down.sql"

check:
	go mod tidy
	$(MAKE) generate
	gofmt -w .
	go vet ./...
	$(MAKE) test

ci:
	@test -z "$$(gofmt -l .)" || (echo 'gofmt needed:' && gofmt -l . && exit 1)
	go vet ./...
	$(MAKE) test

clean:
	rm -rf bin/
	go clean -cache -testcache 2>/dev/null || true
