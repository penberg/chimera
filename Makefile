CARGO_TARGET_DIR := $(shell $(CURDIR)/scripts/cargo-target-dir)
CHIMERA := $(CARGO_TARGET_DIR)/debug/chimera
RUNNER ?= $(CHIMERA) run

# `make install` puts an optimized `chimera` under PREFIX:
#
#   make install                     # in ~/.local
#   make install PREFIX=/usr/local   # system-wide
#
# DESTDIR stages the tree somewhere else, for packaging.
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin

# Nothing about the copy-on-write filesystem is Linux-only; it has simply not
# been built for anything else yet. So its tests stay unconditioned in the tree
# and are dropped here instead, until the Darwin port catches up.
EXCLUDE := $(if $(filter Darwin,$(shell uname -s)),--exclude fs,)

# The backends `make conformance` runs the suite under: the translator, and
# syscall user dispatch where the host can run it (x86-64 Linux 5.11 or
# later), which the freshly built Chimera finds out by running a program
# under it. Run one with `make conformance BACKENDS=sud`.
BACKENDS = dbt $(shell $(CHIMERA) run --backend sud --unsafe /bin/true >/dev/null 2>&1 && echo sud)

build:
	cargo build --quiet

# Cargo decides whether the binary is stale, not make: the target directory
# may be shared with other checkouts, so a `chimera` newer than these sources
# is not necessarily built from them.
release:
	cargo build --quiet --release --locked --package chimera-cli
.PHONY: release

install: release
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(CARGO_TARGET_DIR)/release/chimera $(DESTDIR)$(BINDIR)/chimera
.PHONY: install

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/chimera
.PHONY: uninstall

check: conformance-native conformance
.PHONY: check

clean:
	cargo clean
.PHONY: clean

# Run the GitHub Actions CI workflow locally with Agent CI (https://agent-ci.dev/).
ci:
	npx -y @redwoodjs/agent-ci run --workflow .github/workflows/ci.yml
.PHONY: ci

conformance: build
	@for backend in $(BACKENDS); do \
	    echo "# backend: $$backend"; \
	    CHIMERA_BACKEND=$$backend python3 testing/lit.py $(EXCLUDE) --runner "$(RUNNER)" || exit 1; \
	done
.PHONY: conformance

conformance-native:
	python3 testing/lit.py $(EXCLUDE) --runner ""
.PHONY: conformance-native

# The suite with the copy-on-write filesystem bypassed: the guest mutates the
# host directly, so this pins the passthrough path the overlay normally shields.
conformance-unsafe: build
	python3 testing/lit.py $(EXCLUDE) --runner "$(RUNNER) --unsafe"
.PHONY: conformance-unsafe
