CARGO ?= cargo
BIN   := target/release/burnbox
FIXTURE := tests/fixtures/dirty-repo

.PHONY: all build release test lint clippy fmt smoke smoke-macos clean check musl-init

all: build

build:
	$(CARGO) build -p burnbox-cli --bin burnbox

release:
	$(CARGO) build --release -p burnbox-cli --bin burnbox

test:
	$(CARGO) test --workspace

clippy:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

lint: clippy

fmt:
	$(CARGO) fmt --all

check:
	$(CARGO) check --workspace --all-targets

# End-to-end smoke tests against the synthetic dirty fixture.
# `audit` is expected to exit non-zero on hosts where the selected backend's
# prerequisites are missing (fail-closed) — the receipt is still printed.
smoke: release
	@echo "== burnbox audit $(FIXTURE) =="
	-$(BIN) audit $(FIXTURE) || true
	@echo "== burnbox run $(FIXTURE) --dry-run =="
	-$(BIN) run $(FIXTURE) --dry-run || true
	@echo "== burnbox run $(FIXTURE) --tier lite --net none --dry-run (mock backend) =="
	BURNBOX_USE_MOCK=1 $(BIN) run $(FIXTURE) --tier lite --net none --dry-run

# Real-hardware smoke test for the Tier 2 paths CI cannot exercise (warm VM
# pool, warm claim + burn, ls --json, bench). Needs macOS + Apple Silicon +
# Tart + Softnet; run `burnbox setup --yes` first.
smoke-macos: release
	BURNBOX=$(BIN) sh scripts/smoke-macos.sh

# Phase 2: static musl guest init (`burnbox-init` over virtio-vsock) ships with
# the embedded libkrun backend. This target is intentionally explicit so nobody
# mistakes Phase 1 for having a guest agent.
musl-init:
	@echo "burnbox-init (static musl guest agent over virtio-vsock) is Phase 2."
	@echo "Phase 1 uses the Tart CLI driver for Tier 2/3 and a deny-first Seatbelt / bwrap profile for Tier 1."

clean:
	$(CARGO) clean
