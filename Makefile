# The build helpers of AccessPQ.
#
# The Makefile drives the Rust core, the Go control plane and the Python
# test suites. The variables CARGO_TARGET_DIR and CARGO_HOME may be set to
# move the build out of the source tree.

CARGO ?= cargo
GO ?= go
PYTHON ?= python3
TARGET_DIR ?= $(CURDIR)/target
BIN_DIR = $(TARGET_DIR)/release

.PHONY: all
all: build test

## Rust -------------------------------------------------------------------

.PHONY: build
build: ## Build the library and the binary in release mode.
	$(CARGO) build --release --locked

.PHONY: debug
debug: ## Build the library and the binary in debug mode.
	$(CARGO) build

.PHONY: test
test: ## Run the Rust test suites.
	$(CARGO) test --all-targets

.PHONY: fmt
fmt: ## Format the Rust sources.
	$(CARGO) fmt --all

.PHONY: fmt-check
fmt-check: ## Check the formatting of the Rust sources.
	$(CARGO) fmt --all -- --check

.PHONY: clippy
clippy: ## Run the clippy lints, with the warnings as errors.
	$(CARGO) clippy --all-targets --all-features -- -D warnings

.PHONY: doc
doc: ## Build the documentation.
	$(CARGO) doc --no-deps --all-features

.PHONY: audit
audit: ## Audit the dependencies.
	cargo install cargo-audit --locked
	cargo audit

.PHONY: deny
deny: ## Check the licences, the bans and the sources of the dependencies.
	cargo install cargo-deny --locked
	cargo deny check advisories bans licenses sources

## Control plane ----------------------------------------------------------

.PHONY: control
control: ## Build the Go control plane.
	cd control && $(GO) build -trimpath -o bin/accesspq-control ./cmd/accesspq-control

.PHONY: control-test
control-test: ## Run the tests of the control plane.
	cd control && $(GO) test -race ./...

.PHONY: control-vet
control-vet: ## Vet the sources of the control plane.
	cd control && $(GO) vet ./...

## Python -----------------------------------------------------------------

.PHONY: install-deps
install-deps: ## Install the test dependencies.
	$(PYTHON) -m pip install -r tests/requirements.txt

.PHONY: pytest
pytest: ## Run the Python test suites.
	ACCESSPQ_BIN=$(BIN_DIR)/accesspq \
	ACCESSPQ_CONTROL_BIN=$(CURDIR)/control/bin/accesspq-control \
	$(PYTHON) -m pytest tests/ -v

.PHONY: fuzz-rust
fuzz-rust: ## Run the fuzzing campaigns of the Rust code.
	rustup toolchain install nightly --profile minimal
	cargo +nightly install cargo-fuzz --locked
	for target in frame control sanitize resume chunk contacts identity; do \
		cargo +nightly fuzz run $$target -- -max_total_time=$${FUZZ_TIME:-180}; \
	done

.PHONY: fuzz
fuzz: ## Run the fuzzing campaigns.
	ACCESSPQ_BIN=$(BIN_DIR)/accesspq \
	ACCESSPQ_CONTROL_BIN=$(CURDIR)/control/bin/accesspq-control \
	ACCESSPQ_FUZZ_ITERATIONS=100000 \
	$(PYTHON) -m pytest tests/test_fuzz.py -v

## Scenarios ---------------------------------------------------------------

.PHONY: chat-e2e
chat-e2e: ## Run the live end-to-end encrypted conversation.
	BIN=$(BIN_DIR)/accesspq bash scripts/chat-e2e.sh

.PHONY: identity-e2e
identity-e2e: ## Run the live test of the identity model.
	BIN=$(BIN_DIR)/accesspq bash scripts/identity-e2e.sh

## Everything --------------------------------------------------------------

.PHONY: dist
dist: ## Pack the sources and the binaries of the distribution.
	bash scripts/dist.sh

.PHONY: ci
ci: fmt-check clippy test control-vet control-test ## Run every check of the continuous integration.

.PHONY: clean
clean: ## Remove the build artefacts.
	$(CARGO) clean
	rm -rf control/bin

.PHONY: help
help: ## Show this help.
	@grep -hE '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'
