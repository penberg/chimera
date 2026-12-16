CARGO_TARGET_DIR := $(shell $(CURDIR)/scripts/cargo-target-dir)
CHIMERA := $(CARGO_TARGET_DIR)/debug/chimera
RUNNER ?= $(CHIMERA) run

# `make install` puts an optimized `chimera` under PREFIX:
#
#   make install                     # in ~/.local
#   make install PREFIX=/usr/local   # system-wide
#
# DESTDIR stages the tree somewhere else, for packaging.
#
# Each step prints one line such as `  INSTALL ~/.local/bin/chimera`.
# `make V=1` prints the commands instead.
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin

# $(Q) hides a command, and $(call msg,VERB,what) announces it. With V=1
# the command is shown instead; with `make -s` nothing is.
ifeq ($(V),1)
  Q =
  msg =
else
  Q = @
  msg = @printf '  %-8s %s\n' '$(1)' '$(2)'
endif
ifneq ($(findstring s,$(firstword -$(MAKEFLAGS))),)
  msg =
endif

# The backends `make conformance` runs the suite under: the translator,
# syscall user dispatch where the host can run it (x86-64 Linux 5.11 or
# later), and the isolation sandbox where the host lets an unprivileged user
# create namespaces and mount FUSE. The freshly built Chimera finds out by
# running a program under each. Run one with `make conformance BACKENDS=sud`.
BACKENDS = dbt \
	$(shell $(CHIMERA) run --backend sud --unsafe /bin/true >/dev/null 2>&1 && echo sud) \
	$(shell $(CHIMERA) run --backend isolate --rm /bin/true >/dev/null 2>&1 && echo isolate)

build:
	$(call msg,CARGO,$(CHIMERA))
	$(Q)cargo build --quiet

# Cargo decides whether the binary is stale, not make: the target directory
# may be shared with other checkouts, so a `chimera` newer than these sources
# is not necessarily built from them.
release:
	$(call msg,CARGO,$(CARGO_TARGET_DIR)/release/chimera)
	$(Q)cargo build --quiet --release --locked --package chimera-cli
.PHONY: release

install: release
	$(call msg,INSTALL,$(DESTDIR)$(BINDIR)/chimera)
	$(Q)install -d $(DESTDIR)$(BINDIR)
	$(Q)install -m 755 $(CARGO_TARGET_DIR)/release/chimera $(DESTDIR)$(BINDIR)/chimera
.PHONY: install

uninstall:
	$(call msg,RM,$(DESTDIR)$(BINDIR)/chimera)
	$(Q)rm -f $(DESTDIR)$(BINDIR)/chimera
.PHONY: uninstall

check: conformance-native conformance
.PHONY: check

clean:
	$(call msg,CLEAN,$(CARGO_TARGET_DIR))
	$(Q)cargo clean
.PHONY: clean

# Run the GitHub Actions CI workflow locally with Agent CI (https://agent-ci.dev/).
ci:
	$(call msg,CI,.github/workflows/ci.yml)
	$(Q)npx -y @redwoodjs/agent-ci run --workflow .github/workflows/ci.yml
.PHONY: ci

conformance: build
	$(Q)for backend in $(BACKENDS); do \
	    printf '  %-8s %s\n' LIT "conformance ($$backend)"; \
	    CHIMERA_BACKEND=$$backend python3 testing/lit.py --runner "$(RUNNER)" || exit 1; \
	done
.PHONY: conformance

conformance-native:
	$(call msg,LIT,conformance (native))
	$(Q)python3 testing/lit.py --runner ""
.PHONY: conformance-native

# The suite through a release build of the runtime. Optimized code is what a
# user actually runs, and it is not interchangeable with the debug build for
# testing: the one known intermittent failure reproduces only here, so a green
# `conformance` is not evidence about it.
conformance-release:
	$(call msg,CARGO,$(CARGO_TARGET_DIR)/release/chimera)
	$(Q)cargo build --release --quiet
	$(call msg,LIT,conformance (release))
	$(Q)python3 testing/lit.py --runner "$(CARGO_TARGET_DIR)/release/chimera run"
.PHONY: conformance-release

# The suite with the copy-on-write filesystem bypassed: the guest mutates the
# host directly, so this pins the passthrough path the overlay normally shields.
conformance-unsafe: build
	$(call msg,LIT,conformance (unsafe))
	$(Q)python3 testing/lit.py --runner "$(RUNNER) --unsafe"
.PHONY: conformance-unsafe
