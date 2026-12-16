//! A run as an identity: what it sees of the filesystem and of the
//! environment, from the secrets the identity holds.

use std::{
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

use crate::{
    cmd::fs::filesystems_dir,
    identity::{Store, check_name, home, names},
};

/// The environment every run as an identity gets. Anything else must be the
/// variable of a secret the identity holds.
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
    /// The identity's full name: `parent/name` for a run started inside
    /// another run as an identity.
    pub name: String,
    /// The secrets it holds.
    pub granted: Vec<String>,
    /// Paths that do not exist for it, wherever they are.
    pub hidden: Vec<PathBuf>,
    /// Directories whose host contents it does not see.
    pub closed: Vec<PathBuf>,
    /// Paths inside closed directories that it sees.
    pub open: Vec<PathBuf>,
    /// The variables of the secrets it holds.
    env: Vec<String>,
}

impl Policy {
    /// The policy for a run as `name`, keeping only the secrets in `keep`
    /// when given.
    pub fn new(name: &str, keep: Option<&str>) -> Result<Self, String> {
        check_name(name).map_err(|e| format!("identity {e}"))?;
        let store = Store::load()?;
        // Inside a run as an identity, what the caller holds is what that
        // run was granted.
        let parent = env::var("CHIMERA_IDENTITY").ok();
        let caller = parent
            .as_ref()
            .map(|_| names(&env::var("CHIMERA_SECRETS").unwrap_or_default()));
        let granted = store.granted(name, caller.as_deref(), keep.map(names))?;
        let grant = store.grant(&granted);
        // Chimera passes a variable through; it does not know the value.
        for var in grant.env.iter().filter(|var| env::var_os(var).is_none()) {
            let secret = store
                .secrets
                .iter()
                .find(|(_, s)| s.env.as_deref() == Some(var.as_str()))
                .map_or("?", |(name, _)| name.as_str());
            eprintln!("chimera: warning: ${var} is not set, so '{secret}' has nothing to pass on");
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
        // secret opens the directory around it.
        let mut hidden = grant.hidden;
        for path in [Store::path(), filesystems_dir()] {
            hidden.push(real(&path));
            hidden.push(path);
        }

        // Open inside the closed directories: what the identity holds, the
        // directory the run starts in, and this program. Started in the
        // home directory or above it, there is no project to open.
        let mut open = grant.open;
        open.extend(env::current_exe().ok().map(|exe| real(&exe)));
        if let Ok(cwd) = env::current_dir() {
            let cwd = real(&cwd);
            if !home.starts_with(&cwd) {
                open.push(cwd);
            }
        }

        Ok(Policy {
            name: match parent {
                Some(parent) => format!("{parent}/{name}"),
                None => name.to_string(),
            },
            granted,
            hidden,
            closed,
            open,
            env: grant.env,
        })
    }

    /// Open a path the run itself needs inside a closed directory, such as
    /// the prompt's startup files.
    pub fn also_open(&mut self, path: &Path) {
        self.open.push(real(path));
    }

    /// The guest's environment: the base list and the identity's variables
    /// from the host's, plus `CHIMERA_IDENTITY` and `CHIMERA_SECRETS`, and
    /// `ZDOTDIR` pointing at `zdotdir` when given.
    pub fn environment(&self, zdotdir: Option<&Path>) -> Vec<(OsString, OsString)> {
        let mut envs: Vec<(OsString, OsString)> = env::vars_os()
            .filter(|(key, _)| key.to_str().is_some_and(|key| self.passes(key)))
            .collect();
        envs.push(("CHIMERA_IDENTITY".into(), self.name.clone().into()));
        envs.push(("CHIMERA_SECRETS".into(), self.granted.join(",").into()));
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
