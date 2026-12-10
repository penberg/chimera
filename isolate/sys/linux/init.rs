//! The sandbox's init: the first process in the new namespaces, PID 1 of the
//! guest's PID namespace. It mounts the root the supervisor serves, builds
//! the kernel filesystems on top of it, moves into it, gives up its power
//! over the mounts, and runs the guest. Its exit is the sandbox's: when it
//! exits, the kernel kills every process left in the PID namespace, so it
//! stays until the last of them has exited, reaping the orphans the PID
//! namespace hands it.

use std::{
    ffi::CString,
    fs::OpenOptions,
    io::{self, PipeWriter, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt, net::UnixStream, process::CommandExt},
    },
    path::Path,
    process::Command,
    ptr,
};

use crate::Sandbox;

use super::fd;

/// The caller's user and group ids on the host.
#[derive(Clone, Copy)]
pub struct Ids {
    pub uid: u32,
    pub gid: u32,
}

/// Where init mounts the root before moving into it. Any directory would do:
/// the mount namespace is init's own, and the old root, this directory
/// included, is detached once init has moved.
const STAGE: &str = "/tmp";

/// Build the sandbox, run the guest, send its exit code to `status`, and wait
/// out every process left in the sandbox. Returns init's exit code: 0, or 1
/// if the sandbox could not be built, which `status` then carries too.
pub fn run(
    sandbox: &Sandbox,
    cwd: &Path,
    ids: Ids,
    supervisor: UnixStream,
    mut status: PipeWriter,
) -> i32 {
    let guest = match build(ids, supervisor).and_then(|()| spawn(sandbox, cwd)) {
        Ok(guest) => guest,
        Err(err) => {
            eprintln!("chimera: isolate: {err}");
            let _ = status.write_all(&1i32.to_ne_bytes());
            return 1;
        }
    };
    // Init holds the caller's stdin and stdout only because it forked the
    // guest; past that, holding them would keep a pipe open after the
    // guest's last use of it.
    fd::detach_stdio();
    let guest = match guest {
        Guest::Running(pid) => pid,
        Guest::Unstarted(code) => {
            let _ = status.write_all(&code.to_ne_bytes());
            return 0;
        }
    };
    loop {
        let mut wstatus = 0;
        let pid = unsafe { libc::waitpid(-1, &mut wstatus, 0) };
        if pid == guest {
            let _ = status.write_all(&exit_code(wstatus).to_ne_bytes());
        } else if pid < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return 0;
        }
    }
}

/// The guest init started, or the exit code a shell reports for a program it
/// could not start.
enum Guest {
    Running(libc::pid_t),
    Unstarted(i32),
}

/// A wait status as an exit code: the code, or 128 plus the signal number.
fn exit_code(wstatus: libc::c_int) -> i32 {
    if libc::WIFEXITED(wstatus) {
        libc::WEXITSTATUS(wstatus)
    } else {
        128 + libc::WTERMSIG(wstatus)
    }
}

fn build(ids: Ids, supervisor: UnixStream) -> io::Result<()> {
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
    // The caller's ids map to themselves and no others can be mapped without
    // a privileged helper, which is why the supervisor reports the caller as
    // every file's owner.
    map_ids(ids)?;
    mount(None, "/", None, libc::MS_REC | libc::MS_PRIVATE, None)?;
    let fuse: OwnedFd = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open("/dev/fuse")
        .map_err(|e| io::Error::new(e.kind(), format!("/dev/fuse: {e}")))?
        .into();
    let options = format!(
        "fd={},rootmode=40000,user_id={},group_id={}",
        fuse.as_raw_fd(),
        ids.uid,
        ids.gid
    );
    mount(
        Some("chimera"),
        STAGE,
        Some("fuse.chimera"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some(&options),
    )?;
    fd::send(&supervisor, fuse)?;
    drop(supervisor);

    // The kernel's own filesystems cannot be served through FUSE. `/proc` is
    // this PID namespace's; `/sys` and `/dev` are the host's, `/sys`
    // read-only. Shared memory gets a tmpfs of its own, since the host's
    // `/dev/shm` is not copy-on-write.
    mount(
        Some("proc"),
        &format!("{STAGE}/proc"),
        Some("proc"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        None,
    )?;
    let sys = format!("{STAGE}/sys");
    mount(Some("/sys"), &sys, None, libc::MS_BIND | libc::MS_REC, None)?;
    read_only(&sys)?;
    let dev = format!("{STAGE}/dev");
    mount(Some("/dev"), &dev, None, libc::MS_BIND | libc::MS_REC, None)?;
    if Path::new(&format!("{dev}/shm")).is_dir() {
        mount(
            Some("tmpfs"),
            &format!("{dev}/shm"),
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            None,
        )?;
    }

    std::env::set_current_dir(STAGE)?;
    let dot = c".";
    check(
        unsafe { libc::syscall(libc::SYS_pivot_root, dot.as_ptr(), dot.as_ptr()) } as i32,
        "pivot_root",
    )?;
    check(
        unsafe { libc::umount2(dot.as_ptr(), libc::MNT_DETACH) },
        "detach the old root",
    )?;
    std::env::set_current_dir("/")?;

    // From here on init, and the guest after it, hold no capability over
    // the mount namespace: it belongs to the user namespace left behind.
    check(unsafe { libc::unshare(libc::CLONE_NEWUSER) }, "unshare")?;
    map_ids(ids)?;
    check(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
        "no_new_privs",
    )?;
    // Init's memory holds the host environment the guest may not have been
    // given; the guest runs as the same user and could otherwise read it.
    check(
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) },
        "undumpable",
    )?;
    Ok(())
}

/// Start the guest.
fn spawn(sandbox: &Sandbox, cwd: &Path) -> io::Result<Guest> {
    let mut cmd = Command::new(&sandbox.program);
    cmd.args(&sandbox.args);
    if let Some(envs) = &sandbox.envs {
        cmd.env_clear();
        cmd.envs(envs.iter().map(|(k, v)| (k, v)));
    }
    if cwd.is_dir() {
        cmd.current_dir(cwd);
    }
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::signal(libc::SIGQUIT, libc::SIG_DFL);
            Ok(())
        });
    }
    // Report a program that cannot be started the way a shell does.
    match cmd.spawn() {
        Ok(child) => Ok(Guest::Running(child.id() as libc::pid_t)),
        Err(err) => {
            eprintln!("chimera: {}: {err}", sandbox.program.display());
            let code = if err.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            Ok(Guest::Unstarted(code))
        }
    }
}

/// Map the caller's ids to themselves in the current user namespace.
fn map_ids(ids: Ids) -> io::Result<()> {
    std::fs::write("/proc/self/setgroups", "deny")?;
    std::fs::write("/proc/self/uid_map", format!("{0} {0} 1", ids.uid))?;
    std::fs::write("/proc/self/gid_map", format!("{0} {0} 1", ids.gid))
}

/// Make a mount and every mount below it read-only.
fn read_only(target: &str) -> io::Result<()> {
    let target = cstring(target)?;
    let attr = libc::mount_attr {
        attr_set: libc::MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            -1,
            target.as_ptr(),
            libc::AT_RECURSIVE,
            &attr,
            size_of::<libc::mount_attr>(),
        )
    };
    check(rc as i32, "make /sys read-only")
}

fn mount(
    src: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let src = src.map(cstring).transpose()?;
    let target_c = cstring(target)?;
    let fstype = fstype.map(cstring).transpose()?;
    let data = data.map(cstring).transpose()?;
    let rc = unsafe {
        libc::mount(
            src.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            target_c.as_ptr(),
            fstype.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            flags,
            data.as_ref().map_or(ptr::null(), |s| s.as_ptr().cast()),
        )
    };
    check(rc, &format!("mount {target}"))
}

fn cstring(s: &str) -> io::Result<CString> {
    CString::new(Path::new(s).as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn check(rc: i32, what: &str) -> io::Result<()> {
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(err.kind(), format!("{what}: {err}")));
    }
    Ok(())
}
