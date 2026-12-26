# Experimental. Not audited. Not for production use.

.PHONY: setup vectors check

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
