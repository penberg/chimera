//! The supervisor: the processes that stay in the host's namespaces. The
//! caller waits for the guest's exit code; a server forked off it serves the
//! guest's root over FUSE for as long as anything in the sandbox runs, which
//! may be longer than the guest itself.
//!
//! The FUSE mount exists only in the sandbox's mount namespace. The
//! sandbox's init opens `/dev/fuse`, mounts it there and hands the
//! descriptor back, so the server's own view of the host, through which it
//! answers every request, never contains the mount it is serving and cannot
//! reach back into it. Init opens the device rather than inheriting it
//! because the kernel mounts a FUSE descriptor only for a process in the
//! user namespace that opened it.

use std::{
    io::{self, PipeReader, PipeWriter, Read},
    os::unix::net::UnixStream,
    path::Path,
    thread,
    time::Duration,
};

use chimera_fs::fuse::{Bridge, Session, SessionACL};

use crate::{Exit, Sandbox};

use super::{
    fd,
    init::{self, Ids},
};

pub fn run(sandbox: Sandbox) -> io::Result<Exit> {
    let (status_r, status_w) = io::pipe()?;
    // Inside the new user namespace the ids are unmapped until init maps
    // them, so they are read here.
    let ids = Ids {
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| "/".into());

    // A terminal interrupt is for the guest, which init gives the default
    // disposition back to. The caller reports how the guest took it, and the
    // server must outlive it to serve its files.
    let sigint = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
    let sigquit = unsafe { libc::signal(libc::SIGQUIT, libc::SIG_IGN) };
    let restore = || unsafe {
        libc::signal(libc::SIGINT, sigint);
        libc::signal(libc::SIGQUIT, sigquit);
    };

    let server = unsafe { libc::fork() };
    if server < 0 {
        let err = io::Error::last_os_error();
        restore();
        return Err(err);
    }
    if server == 0 {
        drop(status_r);
        let served = serve(sandbox, &cwd, ids, status_w);
        restore();
        return served.map(|()| Exit::Served);
    }
    drop(status_w);
    drop(sandbox);
    let code = guest_status(status_r);
    restore();
    code.map(Exit::Guest)
}

/// Read the guest's exit code, which init sends when the guest exits. End of
/// stream before it means init failed, and has said why.
fn guest_status(mut status: PipeReader) -> io::Result<i32> {
    let mut code = [0u8; 4];
    match status.read_exact(&mut code) {
        Ok(()) => Ok(i32::from_ne_bytes(code)),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            Err(io::Error::other("the sandbox exited before the guest ran"))
        }
        Err(err) => Err(err),
    }
}

/// Start the sandbox's init and serve its root until every process in the
/// sandbox has exited.
fn serve(sandbox: Sandbox, cwd: &Path, ids: Ids, status: PipeWriter) -> io::Result<()> {
    let (channel, init_channel) = UnixStream::pair()?;
    let flags = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWIPC
        | libc::SIGCHLD;
    let pid = unsafe { libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0) } as libc::pid_t;
    if pid < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(err.kind(), format!("clone: {err}")));
    }
    if pid == 0 {
        drop(channel);
        // Exit without unwinding or running destructors: the server's state,
        // its filesystem session included, is the server's to release.
        let code = init::run(&sandbox, cwd, ids, init_channel, status);
        unsafe { libc::_exit(code) };
    }
    drop(init_channel);
    drop(status);
    // The caller's stdin and stdout belong to the guest; holding them would
    // keep a pipe open past the guest's last use of it.
    fd::detach_stdio();

    // Init sends the descriptor once it is mounted, before it needs a file
    // from it. If init fails first, it has said why.
    let server = match fd::receive(&channel) {
        Ok(fuse) => {
            // Permissions are the filesystem's to judge, as they are under
            // interposition: the guest may change anything in its own copy,
            // and the host refuses what the caller itself could not do.
            let bridge = Bridge::new(sandbox.root, Duration::ZERO).owner(ids.uid, ids.gid);
            let mut session = Session::from_fd(bridge, fuse, SessionACL::Owner);
            // The loop ends when the kernel tears the connection down, which
            // it does once the sandbox's mount namespace is gone.
            Some(thread::spawn(move || session.run()))
        }
        Err(_) => None,
    };
    wait(pid)?;
    if let Some(server) = server {
        let _ = server.join();
    }
    Ok(())
}

/// Wait for `pid` to exit.
fn wait(pid: libc::pid_t) -> io::Result<()> {
    let mut status = 0;
    loop {
        if unsafe { libc::waitpid(pid, &mut status, 0) } >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}
