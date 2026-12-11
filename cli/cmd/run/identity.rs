//! Who a run is and what it is granted: what it sees of the filesystem and
//! of the environment.

use std::{
    env,
    ffi::OsString,
    fs,
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::{
    cmd::fs::filesystems_dir,
    identity::{Grant, Store, home, is_at_or_below, parent_of, split_list},
};

/// The environment every run gets. Anything else must be a variable it is
/// granted.
const BASE_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "COLORTERM",
    "LANG",
    "TZ",
    "PWD",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "CHIMERA_CONFIG",
    "CHIMERA_BACKEND",
    // Read by libobjc when a process starts; `main` sets it for the guest's
    // own fork children on macOS.
    "OBJC_DISABLE_INITIALIZE_FORK_SAFETY",
];

/// What a run may see.
pub struct Policy {
    /// The identity it runs as; `None` for an unnamed run.
    pub name: Option<String>,
    /// What it is granted: the identity's standing grants and the run's own.
    pub grants: Vec<Grant>,
    /// Paths that do not exist for it, wherever they are.
    pub hidden: Vec<PathBuf>,
    /// Directories whose host contents it does not see.
    pub closed: Vec<PathBuf>,
    /// Paths inside closed directories that it sees.
    pub open: Vec<PathBuf>,
    /// The variables it is granted.
    env: Vec<String>,
    /// Granted variables the host environment does not set, with the values
    /// their objects' commands gave.
    values: Vec<(OsString, OsString)>,
}

impl Policy {
    /// The policy for a run as `ident`, or an unnamed run, that is also
    /// granted `allow`.
    pub fn new(ident: Option<&str>, allow: &[String]) -> Result<Self, String> {
        let store = Store::load()?;
        // Inside a run, the run that starts this one bounds it.
        let caller = env::var("CHIMERA_GRANTS").ok().map(|g| {
            split_list(&g)
                .iter()
                .filter_map(|g| Grant::parse(g).ok())
                .collect::<Vec<_>>()
        });
        let caller_name = env::var("CHIMERA_IDENTITY").ok();
        if let (Some(name), Some(_)) = (ident, &caller) {
            match &caller_name {
                Some(c) if is_at_or_below(name, c) => {}
                Some(c) => return Err(format!("this run is '{c}', and '{name}' is not below it")),
                None => return Err(format!("this run is unnamed, so it cannot run as '{name}'")),
            }
        }
        let mut grants = match ident {
            Some(name) => store.grants_of(name)?,
            None => Vec::new(),
        };

        // A run may be allowed what the identity above its own is granted:
        // anything, for an identity at the top of the tree started from the
        // host.
        let above = match ident.and_then(parent_of) {
            Some(parent) => Some((store.grants_of(parent)?, format!("'{parent}' is"))),
            None => caller.map(|c| (c, "this run is".to_string())),
        };
        for grant in store.parse_grants(allow)? {
            if let Some((above, who)) = &above
                && !store.covers(above, &grant)
            {
                return Err(format!("cannot allow '{grant}': {who} not granted it"));
            }
            if !grants.contains(&grant) {
                grants.push(grant);
            }
        }

        let view = store.view(&grants);
        // A value set in the host environment wins, so that a run started
        // inside a run, which cannot reach what the command reads, keeps the
        // value the outer run was given.
        let mut values = Vec::new();
        for var in view.env.iter().filter(|var| env::var_os(var).is_none()) {
            match view.env_from.get(var) {
                Some(command) => match run_command(command) {
                    Ok(value) => values.push((var.into(), value)),
                    Err(err) => eprintln!("chimera: warning: ${var}: `{command}` {err}"),
                },
                None => eprintln!("chimera: warning: ${var} is granted but not set"),
            }
        }

        // The home directory is closed, and so are the places a session
        // keeps its sockets and tokens: the user's runtime directory and the
        // temporary directories every user shares.
        let home = real(&home());
        let mut closed = vec![home.clone()];
        let runtime = PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }));
        if runtime.is_dir() {
            closed.push(real(&runtime));
        }
        for tmp in [Path::new("/tmp"), Path::new("/var/tmp"), &env::temp_dir()] {
            if tmp.is_dir() {
                closed.push(real(tmp));
            }
        }
        closed.sort();
        closed.dedup();

        // The store is hidden, so that a run cannot grant itself more by
        // writing a store `chimera fs apply` would then adopt, and so is
        // Chimera's state, which holds every kept filesystem, even where a
        // grant opens the directory around it.
        let mut hidden = view.hidden;
        for path in [Store::path(), filesystems_dir()] {
            hidden.push(real(&path));
            hidden.push(path);
        }

        // Open inside the closed directories: what the run is granted, the
        // directory it starts in, and this program. Started in the home
        // directory or above it, there is no project to open.
        let mut open = view.open;
        open.extend(env::current_exe().ok().map(|exe| real(&exe)));
        if let Ok(cwd) = env::current_dir() {
            let cwd = real(&cwd);
            if !home.starts_with(&cwd) {
                open.push(cwd);
            }
        }

        Ok(Policy {
            name: ident.map(String::from),
            grants,
            hidden,
            closed,
            open,
            env: view.env,
            values,
        })
    }

    /// Open a path the run itself needs inside a closed directory, such as
    /// the prompt's startup files.
    pub fn also_open(&mut self, path: &Path) {
        self.open.push(real(path));
    }

    /// The guest's environment: the base list and the granted variables
    /// from the host's, plus `CHIMERA_GRANTS`, `CHIMERA_IDENTITY` for a
    /// named run, and `ZDOTDIR` pointing at `zdotdir` when given.
    pub fn environment(&self, zdotdir: Option<&Path>) -> Vec<(OsString, OsString)> {
        let mut envs: Vec<(OsString, OsString)> = env::vars_os()
            .filter(|(key, _)| key.to_str().is_some_and(|key| self.passes(key)))
            .collect();
        envs.extend(self.values.iter().cloned());
        if let Some(name) = &self.name {
            envs.push(("CHIMERA_IDENTITY".into(), name.into()));
        }
        let grants: Vec<String> = self.grants.iter().map(Grant::to_string).collect();
        envs.push(("CHIMERA_GRANTS".into(), grants.join(",").into()));
        if let Some(dir) = zdotdir {
            envs.push(("ZDOTDIR".into(), dir.into()));
        }
        envs
    }

    fn passes(&self, key: &str) -> bool {
        BASE_ENV.contains(&key) || key.starts_with("LC_") || self.env.iter().any(|v| v == key)
    }
}

/// The output of a shell command run on the host, without its trailing
/// newline. Its standard error stays on the terminal, so that a tool that is
/// not logged in can say so.
fn run_command(command: &str) -> Result<OsString, String> {
    let out = Command::new("/bin/sh")
        .args(["-c", command])
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("could not start: {e}"))?;
    if !out.status.success() {
        return Err(format!("failed: {}", out.status));
    }
    let mut value = out.stdout;
    while value.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        value.pop();
    }
    if value.is_empty() {
        return Err("printed nothing".into());
    }
    Ok(OsString::from_vec(value))
}

/// The path with every symlink on the way resolved, which is how a view
/// receives the paths it decides by; as given if it does not exist.
fn real(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}
