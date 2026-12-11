//! The identity store: the objects on this host that a run may be granted,
//! and the identities that hold grants of them.
//!
//! ```toml
//! [objects.github]
//! path = ["~/.config/gh"]
//! env = ["GH_TOKEN"]
//! env_from = { GH_TOKEN = "gh auth token" }
//!
//! [objects.ssh]
//! path = ["~/.ssh"]
//!
//! [identities.agent]
//! grants = ["github", "~/.cargo"]
//!
//! [identities."agent/tests"]
//! grants = ["~/.cargo"]
//! ```
//!
//! An object is a set of host paths and environment variables, named once.
//! A grant names an object, or writes one out: a path, or `env:NAME` for a
//! variable. An identity's name is its place in a tree, `agent/tests` being
//! a child of `agent`, and a child holds nothing its parent does not. The
//! paths of a named object are hidden from every run that is not granted
//! it, even inside a path the run is granted, so naming an object protects
//! it. The store holds no values: a variable's value comes from the
//! environment a run starts in or, where the object names one in
//! `env_from`, from a shell command run on the host when it is not set
//! there. A credential kept in a keyring thus reaches a run as one value,
//! without the run reaching the keyring.

use std::{
    collections::BTreeMap,
    env, fmt, fs, io,
    path::{Component, Path, PathBuf},
};

use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Object {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// For a variable in `env`, the shell command whose output is its value.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_from: BTreeMap<String, String>,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    #[serde(default)]
    pub grants: Vec<String>,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Store {
    #[serde(default)]
    pub objects: BTreeMap<String, Object>,
    #[serde(default)]
    pub identities: BTreeMap<String, Identity>,
}

/// What a grant names, decided by how it is written.
#[derive(Clone, Debug, PartialEq)]
pub enum Grant {
    /// A plain word: an object in the store.
    Named(String),
    /// Contains a `/` or starts with `~` or `.`: a path.
    Path(String),
    /// `env:NAME`: an environment variable.
    Env(String),
}

impl Grant {
    /// Read a grant as written. A relative path, `./data`, is taken against
    /// the current directory, since a grant outlives the directory it was
    /// written in.
    pub fn parse(text: &str) -> Result<Grant, String> {
        if let Some(var) = text.strip_prefix("env:") {
            check_var(var)?;
            return Ok(Grant::Env(var.to_string()));
        }
        if text.contains('/') || text.starts_with('~') || text.starts_with('.') {
            let path = if text.starts_with('/') || text == "~" || text.starts_with("~/") {
                text.to_string()
            } else {
                let cwd = env::current_dir().map_err(|e| e.to_string())?;
                cwd.join(text).to_string_lossy().into_owned()
            };
            check_path(&path)?;
            let path = tidy(&path);
            // Grants travel in comma-separated lists.
            if path.contains(',') {
                return Err(format!(
                    "path '{path}' cannot be granted: it contains a ','"
                ));
            }
            return Ok(Grant::Path(path));
        }
        check_name(text).map_err(|e| format!("object {e}"))?;
        Ok(Grant::Named(text.to_string()))
    }
}

impl fmt::Display for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Grant::Named(name) => f.write_str(name),
            Grant::Path(path) => f.write_str(path),
            Grant::Env(var) => write!(f, "env:{var}"),
        }
    }
}

/// What a set of grants lets a run see.
pub struct View {
    /// The paths it is granted, as written and as resolved.
    pub open: Vec<PathBuf>,
    /// The paths of the named objects it is not granted. These stay hidden
    /// even inside a granted path.
    pub hidden: Vec<PathBuf>,
    /// The environment variables it is granted.
    pub env: Vec<String>,
    /// The commands that give granted variables their values.
    pub env_from: BTreeMap<String, String>,
}

impl Store {
    /// `$CHIMERA_CONFIG`, else `config.toml` under `$XDG_CONFIG_HOME/chimera`
    /// or `~/.config/chimera`.
    pub fn path() -> PathBuf {
        if let Some(p) = env::var_os("CHIMERA_CONFIG").filter(|p| !p.is_empty()) {
            return PathBuf::from(p);
        }
        let config = match env::var_os("XDG_CONFIG_HOME").filter(|p| !p.is_empty()) {
            Some(dir) => PathBuf::from(dir),
            None => home().join(".config"),
        };
        config.join("chimera/config.toml")
    }

    pub fn load() -> Result<Store, String> {
        let path = Store::path();
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let store: Store = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        store.validate()?;
        Ok(store)
    }

    /// Check the store and write it back. The whole file is rewritten, so
    /// comments in it are lost.
    pub fn save(&self) -> Result<(), String> {
        self.validate()?;
        let path = Store::path();
        let text = toml::to_string(self).map_err(|e| e.to_string())?;
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn validate(&self) -> Result<(), String> {
        for (name, object) in &self.objects {
            check_name(name).map_err(|e| format!("object {e}"))?;
            if object.path.is_empty() && object.env.is_empty() {
                return Err(format!("object '{name}' has neither a path nor a variable"));
            }
            for path in &object.path {
                check_path(path).map_err(|e| format!("object '{name}': {e}"))?;
            }
            for var in &object.env {
                check_var(var).map_err(|e| format!("object '{name}': {e}"))?;
            }
            for (var, command) in &object.env_from {
                if !object.env.contains(var) {
                    return Err(format!(
                        "object '{name}': env_from names ${var}, which is not in env"
                    ));
                }
                if command.trim().is_empty() {
                    return Err(format!("object '{name}': ${var} has an empty command"));
                }
            }
        }
        for (name, identity) in &self.identities {
            check_identity_name(name)?;
            let parent = parent_of(name);
            if let Some(parent) = parent
                && !self.identities.contains_key(parent)
            {
                return Err(format!(
                    "identity '{name}': no identity '{parent}' above it"
                ));
            }
            let grants = self
                .parse_grants(&identity.grants)
                .map_err(|e| format!("identity '{name}': {e}"))?;
            if let Some(parent) = parent {
                let above = self.grants_of(parent)?;
                if let Some(g) = grants.iter().find(|g| !self.covers(&above, g)) {
                    return Err(format!(
                        "identity '{name}' is granted '{g}', which '{parent}' is not"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Read grants as written, each naming a known object if it names one.
    pub fn parse_grants(&self, texts: &[String]) -> Result<Vec<Grant>, String> {
        texts
            .iter()
            .map(|text| {
                let grant = Grant::parse(text)?;
                match &grant {
                    Grant::Named(name) if !self.objects.contains_key(name) => {
                        Err(format!("no object '{name}' (see `chimera object list`)"))
                    }
                    _ => Ok(grant),
                }
            })
            .collect()
    }

    /// The standing grants of the identity `name`.
    pub fn grants_of(&self, name: &str) -> Result<Vec<Grant>, String> {
        let identity = self.identities.get(name).ok_or(format!(
            "no identity '{name}' (see `chimera identity list`)"
        ))?;
        self.parse_grants(&identity.grants)
    }

    /// Whether holding `held` includes `grant`. A named object is included
    /// only by its own name: its paths are hidden from any run not granted
    /// it, whatever paths that run holds. A path is included by a path, or
    /// an object's path, it lies under, and a variable by the same variable.
    pub fn covers(&self, held: &[Grant], grant: &Grant) -> bool {
        match grant {
            Grant::Named(_) => held.contains(grant),
            Grant::Path(path) => {
                let path = expand_one(path);
                self.paths(held).any(|p| path.starts_with(expand_one(&p)))
            }
            Grant::Env(var) => self.vars(held).any(|v| v == *var),
        }
    }

    fn paths<'a>(&'a self, held: &'a [Grant]) -> impl Iterator<Item = String> + 'a {
        held.iter().flat_map(move |g| match g {
            Grant::Path(path) => vec![path.clone()],
            Grant::Named(name) => self
                .objects
                .get(name)
                .map_or(Vec::new(), |o| o.path.clone()),
            Grant::Env(_) => Vec::new(),
        })
    }

    fn vars<'a>(&'a self, held: &'a [Grant]) -> impl Iterator<Item = String> + 'a {
        held.iter().flat_map(move |g| match g {
            Grant::Env(var) => vec![var.clone()],
            Grant::Named(name) => self.objects.get(name).map_or(Vec::new(), |o| o.env.clone()),
            Grant::Path(_) => Vec::new(),
        })
    }

    /// What a run holding `grants` sees: the paths and variables it is
    /// granted, and the paths of every named object it is not.
    pub fn view(&self, grants: &[Grant]) -> View {
        let mut view = View {
            open: self.paths(grants).flat_map(|p| expand(&p)).collect(),
            hidden: Vec::new(),
            env: self.vars(grants).collect(),
            env_from: BTreeMap::new(),
        };
        for (name, object) in &self.objects {
            if grants.contains(&Grant::Named(name.clone())) {
                for (var, command) in &object.env_from {
                    view.env_from
                        .entry(var.clone())
                        .or_insert_with(|| command.clone());
                }
            } else {
                view.hidden
                    .extend(object.path.iter().flat_map(|p| expand(p)));
            }
        }
        view.env.sort();
        view.env.dedup();
        view
    }
}

/// The identity directly above `name`, if it has one.
pub fn parent_of(name: &str) -> Option<&str> {
    name.rsplit_once('/').map(|(parent, _)| parent)
}

/// Whether `name` is `above` or one of the identities under it.
pub fn is_at_or_below(name: &str, above: &str) -> bool {
    name == above
        || name
            .strip_prefix(above)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Names end up in comma-separated lists and in prompts, so they are kept
/// to plain words.
pub fn check_name(name: &str) -> Result<(), String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_.-".contains(c);
    if name.is_empty() || name.starts_with(['.', '-']) || !name.chars().all(plain) {
        return Err(format!(
            "name '{name}' must be letters, digits, '_', '.' or '-', and start with a letter, digit or '_'"
        ));
    }
    Ok(())
}

/// An identity's name is plain words joined by `/`.
pub fn check_identity_name(name: &str) -> Result<(), String> {
    name.split('/')
        .try_for_each(check_name)
        .map_err(|e| format!("identity '{name}': {e}"))
}

/// A path that can never match would grant or hide nothing, silently.
fn check_path(path: &str) -> Result<(), String> {
    if !(path.starts_with('/') || path == "~" || path.starts_with("~/"))
        || Path::new(path)
            .components()
            .any(|c| c == Component::ParentDir)
    {
        return Err(format!(
            "path '{path}' must start with / or ~/ and have no '..'"
        ));
    }
    Ok(())
}

fn check_var(var: &str) -> Result<(), String> {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if var.is_empty() || var.starts_with(|c: char| c.is_ascii_digit()) || !var.chars().all(word) {
        return Err(format!("'{var}' is not a variable name"));
    }
    Ok(())
}

/// A comma-separated list; empty entries are dropped, so `""` lists none.
pub fn split_list(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

pub fn home() -> PathBuf {
    PathBuf::from(env::var_os("HOME").unwrap_or_else(|| "/".into()))
}

/// A path as a grant keeps it: without `.` components or doubled slashes,
/// and under the home directory written with `~`, so that the store reads
/// the same whoever expanded the `~` first, the shell or Chimera.
fn tidy(path: &str) -> String {
    let (tilde, rest) = match path.strip_prefix('~') {
        Some(rest) => (true, rest),
        None => (false, path),
    };
    let mut clean = PathBuf::from(if tilde { "/" } else { "" });
    for c in Path::new(rest).components() {
        match c {
            Component::CurDir => {}
            c => clean.push(c),
        }
    }
    let clean = clean.to_string_lossy().into_owned();
    if tilde {
        return format!("~{}", clean.trim_end_matches('/'));
    }
    let home = home();
    match Path::new(&clean).strip_prefix(&home) {
        Ok(under) if home != Path::new("/") && under.as_os_str().is_empty() => "~".into(),
        Ok(under) if home != Path::new("/") => format!("~/{}", under.display()),
        _ => clean,
    }
}

/// A path with a leading `~` expanded.
fn expand_one(p: &str) -> PathBuf {
    match p.strip_prefix('~') {
        Some(rest) => home().join(rest.trim_start_matches('/')),
        None => PathBuf::from(p),
    }
}

/// [`expand_one`], and if the path leads through symlinks, the real file it
/// names as well, so that a grant covers a symlink together with its target.
fn expand(p: &str) -> Vec<PathBuf> {
    let path = expand_one(p);
    match fs::canonicalize(&path) {
        Ok(real) if real != path => vec![path, real],
        _ => vec![path],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(text: &str) -> Result<Store, String> {
        let store: Store = toml::from_str(text).map_err(|e| e.to_string())?;
        store.validate()?;
        Ok(store)
    }

    const STORE: &str = r#"
        [objects.ssh]
        path = ["/keys/ssh"]
        [objects.token]
        env = ["TOKEN"]
        [objects.cache]
        path = ["/cache"]
        [identities.agent]
        grants = ["token", "cache", "/data", "env:EXTRA"]
        [identities."agent/tests"]
        grants = ["cache", "/data/fixtures"]
    "#;

    fn grants(list: &str) -> Vec<Grant> {
        split_list(list)
            .iter()
            .map(|g| Grant::parse(g).unwrap())
            .collect()
    }

    fn with_child(grant: &str) -> Result<Store, String> {
        store(&format!(
            "{STORE}\n[identities.\"agent/x\"]\ngrants = [\"{grant}\"]\n"
        ))
    }

    #[test]
    fn a_grant_is_read_by_how_it_is_written() {
        assert_eq!(
            Grant::parse("github").unwrap(),
            Grant::Named("github".into())
        );
        assert_eq!(
            Grant::parse("~/.cargo").unwrap(),
            Grant::Path("~/.cargo".into())
        );
        assert_eq!(Grant::parse("~").unwrap(), Grant::Path("~".into()));
        assert_eq!(
            Grant::parse("/etc/x").unwrap(),
            Grant::Path("/etc/x".into())
        );
        assert_eq!(
            Grant::parse("env:GH_TOKEN").unwrap(),
            Grant::Env("GH_TOKEN".into())
        );
        let data = env::current_dir().unwrap().join("data");
        let data = data.to_string_lossy();
        assert_eq!(Grant::parse("./data").unwrap(), Grant::Path(tidy(&data)));
        assert_eq!(
            Grant::parse("/a/./b//c/").unwrap(),
            Grant::Path("/a/b/c".into())
        );
        assert_eq!(Grant::parse("~/./x/").unwrap(), Grant::Path("~/x".into()));
        let home = home().to_string_lossy().into_owned();
        assert_eq!(
            Grant::parse(&format!("{home}/.cargo")).unwrap(),
            Grant::Path("~/.cargo".into())
        );
        assert_eq!(Grant::parse(&home).unwrap(), Grant::Path("~".into()));
        for bad in ["env:1X", "env:", "/a/../b", "-x", "/a,b"] {
            assert!(Grant::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_child_is_granted_only_what_its_parent_is() {
        assert!(store(STORE).is_ok());
        for (grant, why) in [
            ("ssh", "a named object the parent lacks"),
            ("/keys/ssh", "a path outside the parent's"),
            ("/cache2", "a path that only shares a prefix of bytes"),
            ("env:OTHER", "a variable the parent lacks"),
        ] {
            let err = with_child(grant).err().unwrap_or_default();
            assert!(err.contains("which 'agent' is not"), "{why}: {err}");
        }
        for grant in ["/cache/sub", "env:TOKEN", "env:EXTRA", "/data/x"] {
            assert!(with_child(grant).is_ok(), "{grant}");
        }
    }

    #[test]
    fn a_child_needs_its_parent() {
        let err = store("[identities.\"a/b\"]\n").err().unwrap();
        assert!(err.contains("no identity 'a' above it"), "{err}");
    }

    #[test]
    fn a_named_object_is_covered_only_by_its_name() {
        let s = store(STORE).unwrap();
        assert!(!s.covers(&grants("/"), &Grant::Named("ssh".into())));
        assert!(s.covers(&grants("ssh"), &Grant::Named("ssh".into())));
        assert!(s.covers(&grants("ssh"), &Grant::Path("/keys/ssh/id".into())));
    }

    #[test]
    fn objects_need_a_valid_path_or_variable() {
        assert!(store("[objects.o]\n").is_err());
        for path in ["keys", "/a/../b", "~user/x"] {
            let text = format!("[objects.o]\npath = [\"{path}\"]\n");
            assert!(store(&text).is_err(), "{path}");
        }
        for var in ["", "1X", "A-B"] {
            let text = format!("[objects.o]\nenv = [\"{var}\"]\n");
            assert!(store(&text).is_err(), "{var:?}");
        }
        assert!(store("[identities.agent]\ngrants = [\"nothing\"]\n").is_err());
    }

    #[test]
    fn a_view_opens_what_is_granted_and_hides_other_objects() {
        let s = store(STORE).unwrap();
        let v = s.view(&grants("token,/data"));
        assert_eq!(v.open, [PathBuf::from("/data")]);
        assert_eq!(
            v.hidden,
            [PathBuf::from("/cache"), PathBuf::from("/keys/ssh")]
        );
        assert_eq!(v.env, ["TOKEN"]);
        let v = s.view(&grants("ssh,env:X"));
        assert_eq!(v.open, [PathBuf::from("/keys/ssh")]);
        assert_eq!(v.hidden, [PathBuf::from("/cache")]);
        assert_eq!(v.env, ["X"]);
    }

    #[test]
    fn a_command_gives_a_value_only_to_a_run_granted_its_object() {
        let s = store(
            "[objects.gh]\nenv = [\"GH_TOKEN\"]\nenv_from = { GH_TOKEN = \"gh auth token\" }\n",
        )
        .unwrap();
        let v = s.view(&grants("gh"));
        assert_eq!(v.env_from["GH_TOKEN"], "gh auth token");
        assert!(s.view(&grants("env:GH_TOKEN")).env_from.is_empty());
        assert!(store("[objects.gh]\nenv = [\"A\"]\nenv_from = { B = \"true\" }\n").is_err());
        assert!(store("[objects.gh]\nenv = [\"A\"]\nenv_from = { A = \" \" }\n").is_err());
    }

    #[test]
    fn identities_nest_by_name() {
        assert_eq!(parent_of("a/b/c"), Some("a/b"));
        assert_eq!(parent_of("a"), None);
        assert!(is_at_or_below("a/b", "a"));
        assert!(is_at_or_below("a", "a"));
        assert!(!is_at_or_below("ab", "a"));
        assert!(check_identity_name("a//b").is_err());
        assert!(check_identity_name("a/.b").is_err());
    }
}
