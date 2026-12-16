//! A run as an identity: what it sees of the filesystem and of the
//! environment, from what it is granted.

use std::{
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

use crate::{
    cmd::fs::filesystems_dir,
    identity::{Grant, Store, home, is_at_or_below, parent_of, split_list},
};

/// The environment every run as an identity gets. Anything else must be a
/// variable it is granted.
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

/// What a run as an identity may see.
pub struct Policy {
    /// The identity it runs as.
    pub name: String,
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
}

impl Policy {
    /// The policy for a run as `name` that is also granted `allow`.
    pub fn new(name: &str, allow: &[String]) -> Result<Self, String> {
        let store = Store::load()?;
        // Inside a run as an identity, the run that starts this one bounds
        // it: it may run only as that identity or one below it.
        let caller_name = env::var("CHIMERA_IDENTITY").ok();
        if let Some(c) = &caller_name
            && !is_at_or_below(name, c)
        {
            return Err(format!("this run is '{c}', and '{name}' is not below it"));
        }
        let caller = caller_name.as_ref().map(|_| {
            split_list(&env::var("CHIMERA_GRANTS").unwrap_or_default())
                .iter()
                .filter_map(|g| Grant::parse(g).ok())
                .collect::<Vec<_>>()
        });
        let mut grants = store.grants_of(name)?;

        // A run may be allowed what the identity above its own is granted:
        // anything, for an identity at the top of the tree started from the
        // host.
        let above = match parent_of(name) {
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
        // Chimera passes a variable through; it does not know the value.
        for var in view.env.iter().filter(|var| env::var_os(var).is_none()) {
            eprintln!("chimera: warning: ${var} is granted but not set");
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
            name: name.to_string(),
            grants,
            hidden,
            closed,
            open,
            env: view.env,
        })
    }

    /// Open a path the run itself needs inside a closed directory, such as
    /// the prompt's startup files.
    pub fn also_open(&mut self, path: &Path) {
        self.open.push(real(path));
    }

    /// The guest's environment: the base list and the granted variables
    /// from the host's, plus `CHIMERA_IDENTITY` and `CHIMERA_GRANTS`, and
    /// `ZDOTDIR` pointing at `zdotdir` when given.
    pub fn environment(&self, zdotdir: Option<&Path>) -> Vec<(OsString, OsString)> {
        let mut envs: Vec<(OsString, OsString)> = env::vars_os()
            .filter(|(key, _)| key.to_str().is_some_and(|key| self.passes(key)))
            .collect();
        envs.push(("CHIMERA_IDENTITY".into(), self.name.clone().into()));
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

/// The path with every symlink on the way resolved, which is how a view
/// receives the paths it decides by; as given if it does not exist.
fn real(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}
