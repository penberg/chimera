<p align="center">
  <img src=".github/assets/logo.png" alt="Chimera" width="320">
</p>

<h1 align="center">Chimera</h1>

<p align="center">
  <em><strong>Sandbox untrusted code with safe access to the host.</strong></em>
</p>

<p align="center">
  <a href="https://github.com/penberg/chimera/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/penberg/chimera/ci.yml?branch=main&style=flat-square&logo=github&label=CI"></a>
  <a href="https://www.rust-lang.org"><img alt="Built with Rust" src="https://img.shields.io/badge/built%20with-rust-orange?style=flat-square&logo=rust"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-green?style=flat-square"></a>
</p>

---

Chimera is a userspace sandbox for code you don't fully trust — a natural fit
for coding agents that run arbitrary, generated commands on a machine they share
with you. It confines what a process can do to the host while still letting it
reach the host's files and tools, so the code stays useful without being free to
corrupt the system. Because it runs as an ordinary program, Chimera needs no VM,
no container, and no special hardware, kernel features, or privileges — it works
wherever your code already runs.

A program in a sandbox sees the project it starts in, not the rest of your home
directory. Its changes are recorded for you to review, and your files stay as
they were:

![In a terminal, listing the home directory shows seven entries on the host and only my-app in a sandbox. The src directory is deleted in the sandbox and is still there on the host, and chimera fs diff lists the changes the sandbox recorded.](.github/assets/demo-sandbox.gif)

Chimera does this by running unmodified binaries through same-ISA dynamic binary
translation, intercepting each guest system call so the sandbox decides what it
does. Chimera ships as two pieces: a `chimera` command-line tool for wrapping a
process at the shell, and a Rust library for embedding the same runtime in your
own program. Embedders supply a system-call handler that decides what every guest
syscall does — forward it to the host kernel, log it, or virtualize it.

Chimera currently supports **Linux/x86-64** hosts; **Darwin/arm64** support is new and still maturing.

## Getting started

Install the `chimera` command-line tool from GitHub:

```
cargo install --git https://github.com/penberg/chimera chimera-cli
```

Then wrap any command:

```
chimera run /bin/echo hello
```

The wrapped process sees the system and the directory it starts in, but not the
rest of your home directory. Every write, rename, and delete it makes lands in a
private change-set rather than on the host. Every run keeps its change-set under a short id: inspect it with
`chimera fs diff`, resume it with `chimera run --resume <id>`, branch it with
`--from <id>`, browse it as a FUSE mount with `chimera mount <id> <dir>`, or
adopt it onto the host with `chimera fs apply`. `--rm`
discards it on exit, and `--unsafe` runs without one, the process mutating the
host directly.

With no command, `chimera run` starts `/bin/bash` with a compact prompt naming
its filesystem id. `--unsafe` replaces the id with `unsafe`; pass
`--no-prompt` to leave the normal Bash prompt unchanged.

From a checkout, run `make install` instead, which puts `chimera` in
`~/.local/bin`; `PREFIX` names another place. The [manual](MANUAL.md) covers
the `chimera` command in full.

## Tools and roles

The tools you installed in your home directory, and your logins, are not in a
sandbox unless you allow them. Chimera knows where common tools such as
`claude`, `gh` and `ssh` keep their program, configuration and secrets, so you
can allow one by name. A *role* remembers which tools a sandbox may use:

![In a terminal, claude is not found in a plain sandbox. chimera tool show claude lists what Claude Code needs, including a secret. After adding a role named agent with the claude tool, claude runs in a sandbox with that role.](.github/assets/demo-role.gif)

`chimera tool list` shows the tools found on your host, and `--allow <tool>`
allows one for a single run. See
[Roles, tools and grants](MANUAL.md#roles-tools-and-grants) in the manual.

## Library

The `chimera` crate exposes the runtime the CLI is built on.
Implement the `SystemCalls` trait to decide how each guest syscall is
handled:

```rust
use chimera::{Sandbox, SystemCall, SystemCalls, host_syscall};

struct Tracer;

impl SystemCalls for Tracer {
    fn handle(&mut self, call: &mut SystemCall) {
        eprintln!("syscall {}", call.number);
        call.set_result(host_syscall(call));
    }
}

fn main() -> Result<(), chimera::Error> {
    let mut sandbox = Sandbox::new("/bin/echo")?;
    sandbox.args(["hello"]).system_calls(Tracer);
    sandbox.run()?;
    Ok(())
}
```

Worked examples live under [`interpose/examples/`](interpose/examples):

- [`sandbox`](interpose/examples/sandbox/README.md) — an allowlist-based
  system-call sandbox.
- [`strace`](interpose/examples/strace/README.md) — reimplements
  `strace(1)` on top of the same trait.

## Design

See [ARCHITECTURE.md](ARCHITECTURE.md).

## Publications

- Pekka Enberg and Ashwin Rao (2026). Towards Sandboxing Untrusted Agents in
  Userspace. _Tech report._ [[PDF](https://penberg.org/papers/penberg-chimera.pdf)]

## License

This project is licensed under the [MIT license].

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in Chimera by you, shall be licensed as MIT, without any additional
terms or conditions.

[MIT license]: LICENSE.md
