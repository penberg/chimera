//! One module per CLI command, in ash's `cmd/` layout: each command owns
//! its code, `main` stays a thin dispatcher, and options live in `opts.rs`.

pub mod prompt;
pub mod run;
