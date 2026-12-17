//! The `run` path: the guest's file syscalls go through a userspace VFS
//! whose upper layer is the session's change-set, so the run leaves the host
//! untouched.

mod identity;
mod prompt;

use std::{
    env,
    ffi::OsString,
    io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use chimera::{Personality, Sandbox};
use chimera_fs::{HostFs, MountFlags, Namespace, OverlayFs, Vfs, View};

use crate::cmd::fs;
use crate::opts::{Backend, RunCmd};

use identity::Policy;

/// The shell a run with no program starts: the user's own where the host
/// names one, otherwise the platform's default.
fn default_shell() -> String {
    env::var("SHELL").unwrap_or_else(|_| {
        if cfg!(target_os = "macos") {
            "/bin/zsh".into()
        } else {
            "/bin/bash".into()
        }
    })
}

pub fn run(mut cmd: RunCmd) -> ExitCode {
    let backend = match cmd.backend {
        Some(backend) => backend,
        None => match env::var_os("CHIMERA_BACKEND").filter(|v| !v.is_empty()) {
            Some(value) => match crate::opts::parse_backend(&value.to_string_lossy()) {
                Ok(backend) => backend,
                Err(err) => {
                    eprintln!("chimera: CHIMERA_BACKEND: {err}");
                    return ExitCode::FAILURE;
                }
            },
            None => Backend::default(),
        },
    };
    // Every run but --unsafe sees the host through what it is granted.
    let mut policy = if cmd.unsafe_ {
        if cmd.ident.is_some() || !cmd.allow.is_empty() {
            eprintln!("chimera: --unsafe sees the whole live host; it takes no -i or --allow");
            return ExitCode::FAILURE;
        }
        None
    } else {
        match Policy::new(cmd.ident.as_deref(), &cmd.allow) {
            Ok(policy) => Some(policy),
            Err(err) => {
                eprintln!("chimera: {err}");
                return ExitCode::FAILURE;
            }
        }
    };
    // Only a shell Chimera starts on its own gets a badged prompt; a program
    // the user named runs exactly as typed.
    let implicit_shell = cmd.argv.is_empty();
    if implicit_shell {
        cmd.argv.push(default_shell());
    }
    // Route the guest's filesystem syscalls through a userspace VFS mounted
    // at `/`. Every run works in a filesystem: by default it branches one —
    // the live host — so the guest sees what looks like the real tree while
    // every mutation lands in the branch's change-set; `--resume` resumes an
    // existing filesystem instead, and `--unsafe` is the refusal to have one
    // at all. The host changes only through `fs apply`. The host root must
    // exist, so its construction cannot fail.
    let host: Arc<dyn Vfs> = Arc::new(HostFs::new("/").expect("host root / is a directory"));
    let fsys: Option<fs::Filesystem> = if cmd.unsafe_ {
        // The explicit flags contradict --unsafe; the ambient environment
        // variable is merely inert, like any other env a script exports.
        if cmd.from.is_some() || cmd.resume.is_some() || cmd.rm {
            eprintln!("chimera: --unsafe runs without a filesystem");
            return ExitCode::FAILURE;
        }
        None
    } else {
        if cmd.from.is_some() && cmd.resume.is_some() {
            eprintln!(
                "chimera: a run either branches with --from or resumes with --resume, not both"
            );
            return ExitCode::FAILURE;
        }
        // The environment supplies a default for --resume only; an explicit
        // verb always wins over an inherited one.
        let env_resume = (cmd.from.is_none() && cmd.resume.is_none())
            .then(|| env::var_os("CHIMERA_FS"))
            .flatten();
        let from_env = env_resume.is_some();
        let resume = cmd.resume.clone().map(OsString::from).or(env_resume);
        if cmd.rm && resume.is_some() {
            eprintln!(
                "chimera: --rm discards a fresh branch, not a filesystem resumed with --resume{}",
                if from_env { " (CHIMERA_FS)" } else { "" },
            );
            return ExitCode::FAILURE;
        }
        let selector = resume
            .clone()
            .or_else(|| cmd.from.clone().map(OsString::from));
        if let Some(sel) = &selector
            && let Some(scheme) = fs::scheme(sel)
        {
            eprintln!(
                "chimera: unknown filesystem scheme \"{scheme}:\" (a path whose first component contains a colon needs a leading ./)",
            );
            return ExitCode::FAILURE;
        }
        // A locator names a filesystem; the verb decides what happens to
        // it: `--from` branches, leaving the source exactly as it was, and
        // `--resume` resumes, accumulating changes into the named filesystem.
        // An id names a kept change-set under the state directory, a path
        // names a change-set directory in place, and `host` is the default
        // branch point spelled out, so what `fs list` prints in its FROM
        // column can be typed straight back; a generated id is 8 hex
        // characters and can never collide with the word.
        let fsys = match &resume {
            Some(sel) if sel.as_bytes() == b"host" => {
                eprintln!(
                    "chimera: --resume host mutates the live host; that operation is spelled --unsafe"
                );
                return ExitCode::FAILURE;
            }
            Some(sel) if sel.as_bytes().contains(&b'/') => fs::attach(sel),
            Some(sel) => fs::resume(&sel.to_string_lossy()),
            None => match &cmd.from {
                Some(sel) if sel == "host" => fs::create(&describe(&cmd)),
                Some(sel) => fs::branch(sel, &describe(&cmd)),
                None => fs::create(&describe(&cmd)),
            },
        };
        let fsys = match fsys {
            Ok(fsys) => fsys,
            Err(err) => {
                eprintln!("chimera: cannot open filesystem: {err}");
                return ExitCode::FAILURE;
            }
        };
        // A filesystem the user named is self-evident; one inherited from
        // the environment is not, and a stale exported CHIMERA_FS would
        // otherwise change both what the guest sees and what it mutates
        // with no visible cause.
        if from_env && let Some(sel) = &resume {
            eprintln!(
                "chimera: --resume {} (CHIMERA_FS)",
                Path::new(sel).display()
            );
        }
        Some(fsys)
    };
    // Badge the shell Chimera started itself, through whichever startup
    // mechanism that shell has. Held for the whole run: dropping the prompt
    // removes its startup files.
    let mut zdotdir: Option<PathBuf> = None;
    let _prompt = if implicit_shell && !cmd.no_prompt {
        let badge = fsys.as_ref().map(|fsys| {
            let badge = prompt::filesystem_badge(fsys);
            match policy.as_ref().and_then(|p| p.name.as_ref()) {
                Some(name) => format!("{name} {badge}"),
                None => badge,
            }
        });
        match prompt::shell_kind(Path::new(&cmd.argv[0])) {
            Some(shell) => match prompt::Prompt::new(&shell, badge.as_deref()) {
                Ok(prompt) => {
                    match shell {
                        prompt::Shell::Bash => {
                            cmd.argv.push("--rcfile".into());
                            cmd.argv
                                .push(prompt.rcfile().to_string_lossy().into_owned());
                        }
                        prompt::Shell::Zsh => zdotdir = Some(prompt.dir().to_path_buf()),
                    }
                    Some(prompt)
                }
                Err(err) => {
                    eprintln!("chimera: cannot configure prompt: {err}");
                    None
                }
            },
            None => None,
        }
    } else {
        None
    };
    if let (Some(policy), Some(prompt)) = (&mut policy, &_prompt) {
        policy.also_open(prompt.dir());
    }
    // A run sees the host through its view, under the change-set, so that
    // it can still create files where it sees none. A second view over the
    // change-set hides what an earlier run granted a tool may have left at
    // the paths of its secrets.
    let lower = match &policy {
        Some(p) => Arc::new(View::new(
            host,
            p.hidden.clone(),
            p.closed.clone(),
            p.open.clone(),
        )),
        None => host,
    };
    let root: Arc<dyn Vfs> = match &fsys {
        None => lower,
        Some(fsys) => match OverlayFs::new(lower, &fsys.root) {
            Ok(overlay) => Arc::new(overlay),
            Err(err) => {
                let err = io::Error::from_raw_os_error(err.raw());
                let hint = if err.kind() == io::ErrorKind::Unsupported {
                    " (the delta directory needs a filesystem with user xattrs)"
                } else {
                    ""
                };
                eprintln!(
                    "chimera: cannot open filesystem {}: {err}{hint}",
                    fsys.root.display(),
                );
                return ExitCode::FAILURE;
            }
        },
    };
    let root = match &policy {
        Some(p) => Arc::new(View::new(root, p.hidden.clone(), Vec::new(), Vec::new())),
        None => root,
    };
    let envs = match &policy {
        Some(policy) => Some(policy.environment(zdotdir.as_deref())),
        None => zdotdir.as_deref().map(zdotdir_env),
    };
    let (program, args) = cmd.argv.split_first().expect("argv names a program");
    let program = Path::new(program);
    // Resolve a bare name through `PATH` with existence judged in the same
    // merged view the guest's own syscalls will see, and report a missing
    // program here, before a session starts. The runtime re-resolves the
    // guest path — shebang splice included — when it installs the image.
    let program = match resolve_program(root.as_ref(), program) {
        Ok(program) => program,
        Err(err) => {
            eprintln!("chimera: {err}");
            if let Some(fsys) = fsys {
                fsys.finish(cmd.rm);
            }
            return ExitCode::FAILURE;
        }
    };
    let result = match backend {
        Backend::Interpose(backend) => {
            if policy.is_some() {
                scrub_environment(envs.as_deref().unwrap_or_default());
            }
            interpose(&cmd, backend, &program, args, root, envs)
        }
        #[cfg(target_os = "linux")]
        Backend::Isolate => isolate(&program, args, root, envs),
        #[cfg(not(target_os = "linux"))]
        Backend::Isolate => unreachable!("`isolate` is refused off Linux"),
    };
    if let Some(fsys) = fsys {
        fsys.finish(cmd.rm);
    }
    match result {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("chimera: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Run the guest in the interposition sandbox, its file syscalls served
/// from `root` by the Personality.
fn interpose(
    cmd: &RunCmd,
    backend: chimera::Backend,
    program: &Path,
    args: &[String],
    root: Arc<dyn Vfs>,
    envs: Option<Vec<(OsString, OsString)>>,
) -> Result<i32, String> {
    let mut sandbox = Sandbox::new(program).map_err(|e| e.to_string())?;
    if let Some(mib) = cmd.code_cache_size {
        sandbox.code_cache_size(mib.saturating_mul(1024 * 1024));
    }
    sandbox.backend(backend);
    for (key, value) in envs.into_iter().flatten() {
        sandbox.env(key, value);
    }
    let personality = Personality::new(Namespace::with_root(root, MountFlags::NONE));
    sandbox.system_calls(personality);
    sandbox
        .args(args)
        .run()
        .map(|status| status.code())
        .map_err(|e| e.to_string())
}

/// The interposition sandbox runs the guest in this process, which the
/// kernel reports with the environment it started with: `/proc/self/environ`
/// on Linux, and `KERN_PROCARGS2` on Darwin, read from the strings on the
/// initial stack. Overwrite in place every variable the guest is not given,
/// so that what the kernel reports holds nothing the guest was denied. Only
/// Chimera's own variables stay, for the runtime's tracing switches.
fn scrub_environment(given: &[(OsString, OsString)]) {
    #[cfg(target_os = "linux")]
    unsafe extern "C" {
        static mut environ: *mut *mut libc::c_char;
    }
    #[cfg(target_os = "linux")]
    let mut entry = unsafe { environ };
    #[cfg(target_os = "macos")]
    let mut entry = unsafe { *libc::_NSGetEnviron() };
    if entry.is_null() {
        return;
    }
    unsafe {
        while !(*entry).is_null() {
            let var = *entry;
            let bytes = std::ffi::CStr::from_ptr(var).to_bytes();
            let key = bytes.split(|&b| b == b'=').next().unwrap_or_default();
            let kept =
                key.starts_with(b"CHIMERA_") || given.iter().any(|(k, _)| k.as_bytes() == key);
            if !kept {
                std::ptr::write_bytes(var, 0, bytes.len());
            }
            entry = entry.add(1);
        }
    }
}

/// The guest environment that points zsh at its startup files in `dir`. A
/// sandbox's `env` replaces inheritance, so the host environment is replayed
/// around `$ZDOTDIR`.
fn zdotdir_env(dir: &Path) -> Vec<(OsString, OsString)> {
    env::vars_os()
        .filter(|(key, _)| key != "ZDOTDIR")
        .chain([("ZDOTDIR".into(), dir.into())])
        .collect()
}

/// Run the guest in the isolation sandbox, with `root` served as its `/`.
#[cfg(target_os = "linux")]
fn isolate(
    program: &Path,
    args: &[String],
    root: Arc<dyn Vfs>,
    envs: Option<Vec<(OsString, OsString)>>,
) -> Result<i32, String> {
    let mut sandbox = chimera_isolate::Sandbox::new(program, root);
    for (key, value) in envs.into_iter().flatten() {
        sandbox.env(key, value);
    }
    sandbox.args(args);
    // The process that served the sandbox returns here too, after the
    // guest's last process; its status goes nowhere.
    match sandbox.run().map_err(|e| e.to_string())? {
        chimera_isolate::Exit::Guest(code) => Ok(code),
        chimera_isolate::Exit::Served => Ok(0),
    }
}

/// The command line a filesystem's provenance records.
fn describe(cmd: &RunCmd) -> String {
    cmd.argv.join(" ")
}

/// Resolve `program` to its guest-visible absolute path. A bare name walks
/// `PATH` with each candidate's existence judged in the merged view, so a
/// filesystem whiteout hides a candidate instead of letting the lower host
/// file shadow through.
fn resolve_program(root: &dyn Vfs, program: &Path) -> Result<PathBuf, io::Error> {
    if program.is_absolute() || program.components().count() > 1 {
        let exec = absolutize(program)?;
        root.host_path(&exec).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("program {:?}: no such file or directory", exec.display()),
            )
        })?;
        return Ok(exec);
    }

    let path = env::var_os("PATH").unwrap_or_default();
    for dir in env::split_paths(&path) {
        let candidate = absolutize(&dir.join(program))?;
        if let Some(host) = root.host_path(&candidate)
            && host.is_file()
        {
            return Ok(candidate);
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("program {:?} not found in PATH", program.display()),
    ))
}

/// The lexically absolute form of `path`, anchored at the current directory:
/// the merged view is indexed by absolute guest paths.
fn absolutize(path: &Path) -> Result<PathBuf, io::Error> {
    use std::path::Component;

    let mut out = env::current_dir()?;
    for c in path.components() {
        match c {
            Component::RootDir => out = PathBuf::from("/"),
            Component::Prefix(_) | Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
        }
    }
    Ok(out)
}
