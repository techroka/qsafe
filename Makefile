# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Techroka Authors

# QSafe developer tasks. Uses a local Go toolchain when present, otherwise the
# golang:1.25-bookworm docker image (with module/build caches under .cache/).

SHELL := /bin/bash
.DEFAULT_GOAL := help

COMPOSE  := docker compose -p qsafe-dev
GO_IMAGE := golang:1.25-bookworm
DOCKER_GO = docker run --rm --network host -u $(shell id -u):$(shell id -g) \
	-v "$(CURDIR)":/src -w /src -e HOME=/tmp \
	-e GOCACHE=/src/.cache/go-build -e GOMODCACHE=/src/.cache/gomod \
	-e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 -e QSAFE_TEST_DATABASE_URL \
	$(GO_IMAGE)

ifneq ($(shell command -v go 2>/dev/null),)
GO    := go
GOFMT := gofmt
else
GO    := $(DOCKER_GO) go
GOFMT := $(DOCKER_GO) gofmt
endif

# Load local overrides (git-ignored); fall back to the dev placeholders.
-include .env
QSAFE_DATABASE_URL ?= postgres://qsafe:qsafe-dev-password@127.0.0.1:55432/qsafe?sslmode=disable
export QSAFE_DATABASE_URL QSAFE_S3_ENDPOINT QSAFE_S3_REGION QSAFE_S3_BUCKET QSAFE_S3_ACCESS_KEY \
	QSAFE_S3_SECRET_KEY QSAFE_BLOB_DIR QSAFE_INGEST_ADDR QSAFE_PG_USER QSAFE_PG_PASSWORD QSAFE_PG_DB

# WEB=0 skips the npm steps in test/lint.
WEB ?= 1

GO_FILES = $(shell find . -path ./.cache -prune -o -path ./web -prune -o -path ./node_modules -prune -o -name '*.go' -print)

# Agent version recorded in network-scan audit log lines.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: help build dev up down migrate ingest test test-integration lint fmt e2e check-spdx check-dco

help: ## Show targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  %-18s %s\n", $$1, $$2}'

build: ## Build bin/qsafe-agent, bin/qsafe-ingest, bin/qsafe-migrate (static)
	@mkdir -p bin .cache
	CGO_ENABLED=0 $(GO) build -ldflags "-X main.version=$(VERSION)" -o bin/ ./cmd/...

up: ## Start Postgres + SeaweedFS S3 (127.0.0.1 only) and wait for health
	$(COMPOSE) up -d --wait

dev: up build migrate ## Start dependencies, build, apply migrations

down: ## Stop the qsafe-dev compose project (keeps volumes)
	$(COMPOSE) down

migrate: build ## Apply database migrations
	./bin/qsafe-migrate up

ingest: build ## Run the ingest API on 127.0.0.1:8080 (foreground)
	./bin/qsafe-ingest serve

test: ## Go unit tests (+ web tests if web/ exists)
	@mkdir -p .cache
	$(GO) test ./...
	@if [ "$(WEB)" != 0 ] && [ -f web/package.json ]; then npm --prefix web test; fi

test-integration: ## Store integration test against the dev database
	QSAFE_TEST_DATABASE_URL="$(QSAFE_DATABASE_URL)" $(GO) test -count=1 -run Integration -v ./store/

lint: check-spdx ## SPDX headers + go vet + gofmt check (+ web lint if present)
	@mkdir -p .cache
	$(GO) vet ./...
	@out="$$($(GOFMT) -l $(GO_FILES))"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi; echo "gofmt ok"
	@if [ "$(WEB)" != 0 ] && [ -f web/package.json ]; then npm --prefix web run lint; fi

check-spdx: ## Fail if a source file lacks the SPDX/copyright header
	./scripts/check-spdx.sh

check-dco: ## DCO sign-off check, e.g. make check-dco RANGE=origin/main..HEAD
	@if [ -z "$(RANGE)" ]; then echo "usage: make check-dco RANGE=<base>..<head>"; exit 2; fi
	./scripts/check-dco.sh "$(RANGE)"

fmt: ## gofmt -w all Go files
	$(GOFMT) -w $(GO_FILES)

e2e: build ## End-to-end: compose, migrate, ingest, agent scan of testdata/e2e-sample
	./scripts/e2e.sh
