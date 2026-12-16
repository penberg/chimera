import Chimera.Fs

/-!
# The Chimera specification

Chimera runs a program you do not trust inside your own user account.
Every system call the program makes is routed to a handler, and the
`chimera` command puts a copy-on-write filesystem between the program and
the host, so that nothing it writes reaches the host until you adopt it.

This is the specification of what Chimera promises. Each component is a
file here, and mirrors the Rust it specifies.

## Components

**[The filesystem](Chimera/Fs/index.html).** A run works in a branch of
the host: it sees the host's files, and its changes go to a delta. This
component is the delta and the operations of a guest on it. It proves
that filesystem access is copy-on-write: whatever a guest does, the
host's files are the same afterwards, and what the guest sees is what an
ordinary filesystem would show. Under `--unsafe` there is no branch, and
it proves that what the guest does is then done to the host.

## Out of scope

- **The sandbox.** That a guest reaches the kernel only through Chimera
  is assumed. See
  [ARCHITECTURE.md](https://github.com/penberg/chimera/blob/main/ARCHITECTURE.md).
- **A host that changes.** The host's files are taken as fixed for the
  length of a run.

## Checking the specs

The specs need a Lean toolchain, which [elan](https://lean-lang.org/install/)
installs. From the top of the repository:

```
make specs       # check every definition, example and proof
```

## Reading the specs

These pages are the specs themselves, rendered by
[Verso](https://github.com/leanprover/verso): every sentence on them is
a comment in a Lean file, and every definition and proof is the one Lean
checked.

```
make site
```

builds them, and prints the directory they are in. Open `index.html`
there. The first build fetches and compiles Verso, which takes a few
minutes.
-/
