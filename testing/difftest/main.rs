//! Differential testing: the code, checked against the Lean specs in
//! `specs/` on the same inputs, where any disagreement is a bug in the code
//! or in the specs.
//!
//! A case is made from its seed, so a disagreement is the same on every run.
//! By default the seeds are the same too; `--random` starts from a seed of
//! the time, `--seed` from the one given, and `--cases` runs as many as asked.
//! With `DIFFTEST_DEBUG` set, each operation is printed with what the code
//! answered, errno and all.

mod fs;
mod spec;

use std::{
    error::Error,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const USAGE: &str = "usage: difftest [--seed N] [--cases N] [--random]";

/// What the command line asks for: the seed of the first case, and how many
/// cases, if not the usual number.
pub struct Args {
    pub seed: u64,
    pub cases: Option<u64>,
}

fn parse() -> Result<Args> {
    let mut parsed = Args {
        seed: 0,
        cases: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut number = || -> Result<u64> {
            args.next()
                .and_then(|n| n.parse().ok())
                .ok_or_else(|| USAGE.into())
        };
        match arg.as_str() {
            "--seed" => parsed.seed = number()?,
            "--cases" => parsed.cases = Some(number()?),
            "--random" => {
                parsed.seed = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64
            }
            _ => return Err(USAGE.into()),
        }
    }
    Ok(parsed)
}

fn main() -> ExitCode {
    match parse().and_then(|args| fs::run(&args)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("difftest: {e}");
            ExitCode::FAILURE
        }
    }
}
