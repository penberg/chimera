//! One module per CLI command, in ash's `cmd/` layout: each command owns
//! its code, `main` stays a thin dispatcher, and options live in `opts.rs`.

pub mod fs;
pub mod identity;
pub mod object;
pub mod run;
pub mod version;
// A merged view is served over FUSE, which only the Linux kernel offers.
#[cfg(target_os = "linux")]
pub mod mount;
