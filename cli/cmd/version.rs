//! The `version` command: print the build, host and backend facts.

use std::process::ExitCode;

use crate::opts::VersionCmd;

/// Entry point for `chimera version`.
pub fn command(_cmd: VersionCmd) -> ExitCode {
    println!(
        "chimera version {} {} {} {}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        if chimera::mpk_enabled() {
            "mpk"
        } else {
            "nompk"
        }
    );
    ExitCode::SUCCESS
}
