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

# The backends `make conformance` runs the suite under: the translator,
# syscall user dispatch where the host can run it (x86-64 Linux 5.11 or
# later), and the isolation sandbox where the host lets an unprivileged user
# create namespaces and mount FUSE. The freshly built Chimera finds out by
# running a program under each. Run one with `make conformance BACKENDS=sud`.
BACKENDS = dbt \
	$(shell $(CHIMERA) run --backend sud --unsafe /bin/true >/dev/null 2>&1 && echo sud) \
	$(shell $(CHIMERA) run --backend isolate --rm /bin/true >/dev/null 2>&1 && echo isolate)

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

# The Lean specs of what Chimera promises: every definition, example and
# proof. They need a Lean toolchain, which elan installs.
specs:
	cd specs && lake build
.PHONY: specs

# `difftest` runs the same generated cases on the code and on the specs, and
# stops at the first they disagree on. Arguments are passed on, e.g.
# `make difftest DIFFTEST_ARGS="--random --cases 100000"`.
difftest:
	cd specs && lake build chimera-oracle
	cargo run --quiet --release --package chimera-difftest -- $(DIFFTEST_ARGS)
.PHONY: difftest

# The specs as a web site, rendered by Verso, which the first build fetches
# and compiles. It prints the directory of the pages; open `index.html` in it.
site:
	cd specs/site && lake query :literateHtml
.PHONY: site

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
	    CHIMERA_BACKEND=$$backend python3 testing/lit.py --runner "$(RUNNER)" || exit 1; \
	done
.PHONY: conformance

conformance-native:
	python3 testing/lit.py --runner ""
.PHONY: conformance-native

# The suite through a release build of the runtime. Optimized code is what a
# user actually runs, and it is not interchangeable with the debug build for
# testing: the one known intermittent failure reproduces only here, so a green
# `conformance` is not evidence about it.
conformance-release:
	cargo build --release --quiet
	python3 testing/lit.py --runner "$(CARGO_TARGET_DIR)/release/chimera run"
.PHONY: conformance-release

# The suite with the copy-on-write filesystem bypassed: the guest mutates the
# host directly, so this pins the passthrough path the overlay normally shields.
conformance-unsafe: build
	python3 testing/lit.py --runner "$(RUNNER) --unsafe"
.PHONY: conformance-unsafe
