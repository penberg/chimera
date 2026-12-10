//! Host-OS-specific support code. Each submodule is gated on the matching
//! `target_os` and re-exported host-neutrally, so the shared layer names
//! `sys::hostfs` and `sys::fsops` rather than a per-OS path.

#[cfg(target_os = "macos")]
mod darwin;
#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "macos")]
pub use darwin::{fsops, hostfs};
#[cfg(target_os = "linux")]
pub use linux::{fsops, hostfs};
