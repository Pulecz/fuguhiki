# Written by `make adopt` of llm_vibecoding_standard. Bare `make` prints help.
.DEFAULT_GOAL := help
# Fork of another project only: upstream-owned docs `make docs-check` must not read.
# STANDARD_SKIP := <path> <path>
# Prose width limit, default 128 columns; 0 turns it off (citation-heavy research repos).
# STANDARD_WIDTH := 0
include standard.mk

.PHONY: help test citations
help: ## list targets (default; builds nothing)
	@grep -hE '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | \
		awk -F ':.*## ' '{ printf "  %-10s %s\n", $$1, $$2 }'

test: ## run the tests (python unittest; the page cross-check needs node); fails if they leave files in TMPDIR
	XDG_CONFIG_HOME="$(CURDIR)/tests/no-config" python tools/no_leftovers.py -- \
		python -m unittest discover -s tests -v   # no billing.toml (D-143); rule 35's leftover check

citations: ## every number in a journal's Results (0070 on) or a handoff's Evidence cites its source (D-149; docs only)
	python tools/check_citations.py docs/journal/[0-9]*.md $(wildcard ../*/auditer_handoff.md)

audit: ## show how to run an audit (needs claude + the owner's quota; make never runs it)
	@echo 'python -m fuguhiki audit --repo DIR --range BASE..HEAD --pack nai --model claude-opus-5-5 --out OUTDIR'
