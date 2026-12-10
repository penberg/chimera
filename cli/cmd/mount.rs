//! `chimera mount`: serve a filesystem's merged view through FUSE.
//!
//! The mount presents exactly what a `chimera run` resuming the filesystem
//! would see — the live host below, the filesystem's change-set above — and
//! writes through it land in the change-set, so the host stays untouched
//! until `fs apply`. The FUSE front end itself is `chimera_fs::fuse`; this
//! command opens the filesystem, mounts it and waits for the unmount.
//! Entries and attributes are advertised with a zero TTL by default: the
//! lower layer is the live host, which can change under the mount at any
//! moment, so the kernel is never allowed to cache a resolution. `--cache`
//! raises the TTL for workloads that prefer fewer round trips over
//! host-coherence.

use std::{ffi::OsStr, io, path::PathBuf, process::ExitCode, sync::Arc, time::Duration};

use chimera_fs::{
    HostFs, OverlayFs, Vfs,
    fuse::{Bridge, MountOption, Session},
};

use crate::cmd::fs;
use crate::opts::MountCmd;

/// Entry point for `chimera mount`.
pub fn command(cmd: MountCmd) -> ExitCode {
    match mount(&cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("chimera: {err}");
            ExitCode::FAILURE
        }
    }
}

fn mount(cmd: &MountCmd) -> io::Result<()> {
    if cmd.filesystem == "host" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the live host is already mounted; name a filesystem",
        ));
    }
    if let Some(scheme) = fs::scheme(OsStr::new(&cmd.filesystem)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unknown filesystem scheme \"{scheme}:\" (a path whose first component contains a colon needs a leading ./)"
            ),
        ));
    }
    // The selector reads as `--resume` does: an id names a kept filesystem, a
    // path names a change-set directory, created on first use. The session
    // share keeps `fs rm`/`fs prune` from deleting the tree while mounted.
    let fsys = if cmd.filesystem.contains('/') {
        fs::attach(OsStr::new(&cmd.filesystem))
    } else {
        fs::resume(&cmd.filesystem)
    }
    .map_err(|e| io::Error::new(e.kind(), format!("cannot open filesystem: {e}")))?;

    let mountpoint = PathBuf::from(&cmd.mountpoint);
    if !mountpoint.is_dir() {
        fsys.finish(false);
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("mountpoint {} is not a directory", mountpoint.display()),
        ));
    }

    let host = Arc::new(HostFs::new("/").expect("host root / is a directory"));
    let root: Arc<dyn Vfs> = match OverlayFs::new(host, &fsys.root) {
        Ok(overlay) => Arc::new(overlay),
        Err(err) => {
            let err = io::Error::from_raw_os_error(err.raw());
            let err = io::Error::new(
                err.kind(),
                format!("cannot open filesystem {}: {err}", fsys.root.display()),
            );
            fsys.finish(false);
            return Err(err);
        }
    };

    // `DefaultPermissions` puts permission checking in the kernel, judged
    // from the merged view's own uid/gid/mode — the check a run's guest
    // would face at the host boundary.
    let mut options = vec![
        MountOption::FSName(format!("chimera:{}", fsys.id)),
        MountOption::Subtype("chimera".to_string()),
        MountOption::DefaultPermissions,
    ];
    if cmd.read_only {
        options.push(MountOption::RO);
    }
    let bridge = Bridge::new(root, Duration::from_secs(cmd.cache));
    let mut session = Session::new(bridge, &mountpoint, &options)?;

    // Unmount on SIGINT/SIGTERM. A signal handler cannot unmount (the
    // unmounter takes locks), so the signals are blocked process-wide and a
    // helper thread waits for one synchronously; its unmount ends the
    // session loop below. An external `fusermount -u` ends it the same way.
    let mut unmounter = session.unmount_callable();
    let set = block_signals()?;
    std::thread::spawn(move || {
        let mut sig: libc::c_int = 0;
        if unsafe { libc::sigwait(&set, &mut sig) } == 0 {
            let _ = unmounter.unmount();
        }
    });

    eprintln!(
        "chimera: mounted {} at {}; unmount with `fusermount -u {}` or Ctrl-C",
        fsys.id,
        mountpoint.display(),
        mountpoint.display(),
    );
    let result = session.run();
    drop(session);
    fsys.finish(false);
    result
}

/// Block SIGINT and SIGTERM for this thread and every thread it spawns,
/// returning the set for `sigwait`.
fn block_signals() -> io::Result<libc::sigset_t> {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGTERM);
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(set)
    }
}
