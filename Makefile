# Experimental. Not audited. Not for production use.

.PHONY: setup vectors check interop attack matrix-setup matrix

# Needs the network. Everything after this runs offline.
setup:
	uv sync --locked
	$(MAKE) vectors

vectors:
	uv run --locked python scripts/fetch_vectors.py

check:
	uv run --locked --offline ruff format --check .
	uv run --locked --offline ruff check .
	uv run --locked --offline mypy
	uv run --locked --offline pytest

# The grader's own report for our adapter, with the MUST, SHOULD and leak counts.
interop:
	uv run --locked --offline python -I .vectors/jose-pq-interop/tools/grade.py \
	  --vectors tests/vectors/jose-pq-interop/mldsa-jose.json \
	  --run ".venv/bin/python -I adapters/python/interop_adapter.py {vectors}"

# TARGET is twinsig (exit 0) or naive, a deliberately unsafe verifier that must fail.
TARGET ?= twinsig
attack:
	uv run --locked --offline python -m attacks.runner $(TARGET)

# The attack suite against four other libraries. Needs Go and Node 24 or later; nothing else does.
# `matrix-setup` needs the network once. `matrix` runs offline and writes docs/results/matrix.json.
NODE ?= /usr/bin/node
GO = GOTOOLCHAIN=go1.27.3 go

matrix-setup:
	uv sync --locked --group targets
	cd adapters/node && npm ci --ignore-scripts --no-audit --no-fund
	cd adapters/go && $(GO) mod download

matrix:
	cd adapters/go && test -z "$$(gofmt -l .)"
	cd adapters/go && GOPROXY=off GOFLAGS=-mod=readonly $(GO) vet ./...
	cd adapters/go && GOPROXY=off GOFLAGS=-mod=readonly $(GO) build -o bin/ ./gojose ./jwx
	NODE=$(NODE) uv run --locked --offline --group targets python -m attacks.matrix
