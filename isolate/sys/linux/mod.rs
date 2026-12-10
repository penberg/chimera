//! The Linux isolation sandbox: the [`supervisor`] that serves the guest's
//! root, and the sandbox's [`init`], which builds the guest's view and runs
//! it.

pub mod fd;
pub mod init;
pub mod supervisor;
