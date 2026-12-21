# galene — common Rust dev commands for the whole workspace.
#
# Usage: `make <target>`. Run `make help` for the full list.
#
# No clippy --fix target: it would change what Galène's ported tests do. rustfmt only lays code out,
# so it runs on everything, the ported tests included.

CARGO ?= cargo

# Coverage settings (used by the coverage-* targets, all overridable).
COVERAGE_DIR ?= target/coverage
COVERAGE_MIN ?= 80

# Advisory IDs that `make audit` should ignore, comma- and/or space-separated, e.g.
#   make audit AUDIT_IGNORE=RUSTSEC-2023-0071
AUDIT_IGNORE ?=

COMMA := ,
AUDIT_IGNORE_IDS   := $(strip $(subst $(COMMA), ,$(AUDIT_IGNORE)))
AUDIT_IGNORE_FLAGS := $(foreach id,$(AUDIT_IGNORE_IDS),--ignore $(id))

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help.
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# ---------------------------------------------------------------- lint / test

.PHONY: fmt
fmt: ## Format every crate with rustfmt (rustfmt.toml).
	$(CARGO) fmt --all

.PHONY: fmt-check
fmt-check: ## Fail if any file isn't rustfmt-formatted.
	$(CARGO) fmt --all --check

.PHONY: clippy
clippy: ## Run clippy on every crate, denying warnings.
	$(CARGO) clippy --workspace --all-targets -- -D warnings

.PHONY: test
test: ## Run every crate's tests, as the release workflow does.
	$(CARGO) test --workspace --locked

# ---------------------------------------------------------------- coverage

# cargo resolves `cargo-llvm-cov` from $CARGO_HOME/bin too, so ask cargo rather than the PATH.
.PHONY: coverage-tool
coverage-tool:
	@$(CARGO) llvm-cov --version >/dev/null 2>&1 || \
		{ echo "cargo-llvm-cov not found. Run 'make setup-coverage' first."; exit 1; }

.PHONY: coverage
coverage: coverage-tool ## Print a test coverage summary (requires cargo-llvm-cov).
	$(CARGO) llvm-cov --workspace --summary-only

.PHONY: coverage-html
coverage-html: coverage-tool ## Generate an HTML coverage report (target/coverage/html).
	$(CARGO) llvm-cov --workspace --html --output-dir $(COVERAGE_DIR)
	@echo "    report: $(COVERAGE_DIR)/html/index.html"

.PHONY: coverage-check
coverage-check: coverage-tool ## Fail if line coverage is below COVERAGE_MIN (default 80%).
	$(CARGO) llvm-cov --workspace --summary-only --fail-under-lines $(COVERAGE_MIN)

.PHONY: coverage-clean
coverage-clean: ## Remove coverage profiling data and reports.
	rm -rf $(COVERAGE_DIR)
	-$(CARGO) llvm-cov clean --workspace

# ---------------------------------------------------------------- setup

.PHONY: setup-coverage
setup-coverage: ## Install llvm-tools-preview and cargo-llvm-cov.
	-rustup component add llvm-tools-preview
	MAKEFLAGS= $(CARGO) install cargo-llvm-cov --locked

.PHONY: setup-check
setup-check: ## Install the tools check needs (cargo-machete, -outdated, -sort, -audit).
	-rustup component add clippy
	MAKEFLAGS= $(CARGO) install --locked cargo-machete cargo-outdated cargo-sort cargo-audit

# ---------------------------------------------------------------- docs

.PHONY: doc
doc: ## Build rustdoc for every crate (no dependencies), failing on any rustdoc warning.
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace --no-deps --all-features

# ---------------------------------------------------------------- dependencies

.PHONY: update-dry-run
update-dry-run: ## Show available updates without modifying Cargo.lock.
	$(CARGO) update --dry-run

.PHONY: update
update: ## Update dependencies in Cargo.lock.
	$(CARGO) update

.PHONY: check-unused-deps
check-unused-deps: ## Check for unused dependencies (requires cargo-machete).
	$(CARGO) machete

.PHONY: check-outdated
check-outdated: ## List outdated direct dependencies (requires cargo-outdated).
	$(CARGO) outdated -wR

.PHONY: sort-toml
sort-toml: ## Verify every Cargo.toml is sorted (requires cargo-sort).
	$(CARGO) sort -w -cg

.PHONY: sort-toml-fix
sort-toml-fix: ## Sort every Cargo.toml in place (requires cargo-sort).
	$(CARGO) sort -w -g

.PHONY: audit
audit: ## Check dependencies for security advisories, as CI does (skip some with AUDIT_IGNORE).
	$(CARGO) audit --deny warnings $(AUDIT_IGNORE_FLAGS)

# ---------------------------------------------------------------- bundles

.PHONY: check
check: fmt-check clippy doc check-unused-deps check-outdated sort-toml update-dry-run ## rustfmt, clippy, rustdoc, unused/outdated deps, sorted Cargo.toml files, pending updates.

.PHONY: ci
ci: fmt-check clippy doc check-unused-deps sort-toml audit test ## rustfmt, clippy, rustdoc, unused deps, sorted Cargo.toml files, security audit, tests (doc tests included).

# ---------------------------------------------------------------- clean

.PHONY: clean
clean: ## Remove the target directory.
	$(CARGO) clean
