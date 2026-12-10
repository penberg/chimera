//! Chimera's isolation sandbox: the guest runs natively, with no system call
//! interposition, and the kernel keeps it away from the host. Its root is a
//! [`Vfs`] that the calling process serves over FUSE, so the same
//! copy-on-write filesystem an interposed run sees is what this guest sees,
//! and its writes land in the same change-set.
//!
//! The guest runs in new user, mount, PID and IPC namespaces. Inside them the
//! root is the FUSE mount, `/proc` is the sandbox's own, `/sys` is the host's
//! read-only, and `/dev` is the host's with a private `/dev/shm`. The guest
//! itself runs in a further user namespace, so it holds no capability over
//! those mounts, and with `no_new_privs`. The network and the terminal are
//! the host's.
//!
//! Linux only: the namespaces and FUSE it is built on have no counterpart
//! elsewhere.

#![cfg(target_os = "linux")]

use std::{
    ffi::{OsStr, OsString},
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use chimera_fs::Vfs;

mod sys;

/// A guest program to run isolated, configured but not yet running.
pub struct Sandbox {
    program: PathBuf,
    args: Vec<OsString>,
    envs: Option<Vec<(OsString, OsString)>>,
    root: Arc<dyn Vfs>,
}

impl Sandbox {
    /// Run `program`, a path in `root`, with `root` as the guest's `/`. The
    /// guest's argv[0] is `program`.
    pub fn new(program: impl AsRef<Path>, root: Arc<dyn Vfs>) -> Self {
        Self {
            program: program.as_ref().to_path_buf(),
            args: Vec::new(),
            envs: None,
            root,
        }
    }

    /// Append a single argument to the guest's argv.
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.args.push(arg.as_ref().to_os_string());
        self
    }

    /// Append multiple arguments to the guest's argv.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        for a in args {
            self.arg(a);
        }
        self
    }

    /// Set an environment variable for the guest. The first call replaces
    /// the inherited environment with only the variables set this way.
    pub fn env(&mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> &mut Self {
        self.envs
            .get_or_insert_with(Vec::new)
            .push((key.as_ref().to_os_string(), value.as_ref().to_os_string()));
        self
    }

    /// Run the guest, starting in the calling process's current directory.
    ///
    /// Like `fork`, this returns twice. In the calling process it returns
    /// [`Exit::Guest`] once the guest exits. Processes the guest started may
    /// still be running then, so the filesystem is served from a process
    /// forked off the caller, and `run` returns [`Exit::Served`] there once
    /// the last of them has exited. The calling process must not have
    /// started other threads, since it is forked.
    pub fn run(self) -> io::Result<Exit> {
        sys::linux::supervisor::run(self)
    }
}

/// How [`Sandbox::run`] returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// In the calling process: the guest exited, with this code, or with 128
    /// plus the number of the signal that killed it.
    Guest(i32),
    /// In the process that served the filesystem: every process in the
    /// sandbox has exited.
    Served,
}
