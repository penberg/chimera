//! The identity store: which objects exist on this host and which identity
//! holds which of them.
//!
//! ```toml
//! [objects.ssh]
//! path = ["~/.ssh"]
//!
//! [objects.claude]
//! env = ["ANTHROPIC_API_KEY"]
//!
//! [identities.agent]
//! grants = ["ssh", "claude"]
//!
//! [identities."agent/tests"]
//! grants = ["claude"]
//! ```
//!
//! An identity's name is its place in a tree, `agent/tests` being a child
//! of `agent`, and a child holds nothing its parent does not.
//! An object is a set of host paths and environment variables. A run as an
//! identity sees none of the home directory and almost none of the
//! environment beyond what the objects it holds name. The store holds no
//! values: a variable's value comes from the environment a run
//! starts in.

use std::{
    collections::BTreeMap,
    env, fs, io,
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

/// What a set of objects lets a run see.
pub struct View {
    /// The paths of the objects held, as written and as resolved.
    pub open: Vec<PathBuf>,
    /// The paths of the objects not held. These stay hidden even inside an
    /// open directory.
    pub hidden: Vec<PathBuf>,
    /// The environment variables of the objects held.
    pub env: Vec<String>,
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
        }
        for (name, id) in &self.identities {
            check_identity_name(name)?;
            self.check_known(&id.grants)
                .map_err(|e| format!("identity '{name}': {e}"))?;
            if let Some(parent) = parent_of(name) {
                let p = self.identities.get(parent).ok_or(format!(
                    "identity '{name}': no identity '{parent}' above it"
                ))?;
                check_subset(&id.grants, &p.grants).map_err(|s| {
                    format!("identity '{name}' has object '{s}' that its parent '{parent}' lacks")
                })?;
            }
        }
        Ok(())
    }

    pub fn check_known(&self, names: &[String]) -> Result<(), String> {
        match names.iter().find(|n| !self.objects.contains_key(*n)) {
            Some(n) => Err(format!("unknown object '{n}'")),
            None => Ok(()),
        }
    }

    /// The objects a run as `name` gets: the ones the identity holds and
    /// the ones in `allow`. `caller` is what the sandbox the run starts
    /// from holds, or `None` on the host. A run may be allowed only what
    /// the identity's parent holds, so an identity with no parent, started
    /// from the host, may be allowed anything. No run gets an object its
    /// caller does not hold.
    pub fn granted(
        &self,
        name: &str,
        caller: Option<&[String]>,
        allow: &[String],
    ) -> Result<Vec<String>, String> {
        let configured = self.identities.get(name);
        let mut granted = match (configured, caller) {
            (Some(id), _) => id.grants.clone(),
            // Inside a run, a name the store lacks starts with nothing.
            (None, Some(_)) => Vec::new(),
            (None, None) => {
                return Err(format!(
                    "unknown identity '{name}' (see {})",
                    Store::path().display()
                ));
            }
        };
        self.check_known(allow)?;
        let parent = parent_of(name).and_then(|p| Some((p, self.identities.get(p)?)));
        for object in allow {
            if let Some((parent, above)) = parent
                && !above.grants.contains(object)
            {
                return Err(format!(
                    "cannot allow '{object}': '{parent}' does not hold it"
                ));
            }
            if !granted.contains(object) {
                granted.push(object.clone());
            }
        }
        if let Some(held) = caller {
            check_subset(&granted, held).map_err(|s| {
                format!("'{name}' cannot have object '{s}': the caller does not hold it")
            })?;
        }
        Ok(granted)
    }

    pub fn view(&self, granted: &[String]) -> View {
        let mut view = View {
            open: Vec::new(),
            hidden: Vec::new(),
            env: Vec::new(),
        };
        for (name, object) in &self.objects {
            let paths = object.path.iter().flat_map(|p| expand(p));
            if granted.contains(name) {
                view.open.extend(paths);
                view.env.extend(object.env.iter().cloned());
            } else {
                view.hidden.extend(paths);
            }
        }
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

/// Names end up in comma-separated lists and in `parent/child` identities,
/// so they are kept to plain words.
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

/// A path that can never match would hide nothing, silently.
fn check_path(path: &str) -> Result<(), String> {
    if !(path.starts_with('/') || path.starts_with("~/"))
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

/// Ok if every name in `want` is in `have`, else the first one that is not.
pub fn check_subset<'a>(want: &'a [String], have: &[String]) -> Result<(), &'a str> {
    match want.iter().find(|w| !have.contains(w)) {
        Some(w) => Err(w),
        None => Ok(()),
    }
}

/// A comma-separated list of names; empty entries are dropped, so `""`
/// names none.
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

/// Expand a leading `~`. A path that leads through symlinks yields both the
/// path as written and the real file it names, so that an object covers a
/// symlink together with its target.
fn expand(p: &str) -> Vec<PathBuf> {
    let path = match p.strip_prefix("~/") {
        Some(rest) => home().join(rest),
        None => PathBuf::from(p),
    };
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
        path = ["/keys/ssh", "/keys/gpg"]
        [objects.token]
        env = ["TOKEN", "TOKEN_URL"]
        [objects.other]
        env = ["OTHER"]
        [identities.me]
        grants = ["ssh", "token"]
        [identities."me/agent"]
        grants = ["token"]
    "#;

    #[test]
    fn a_child_holds_only_what_its_parent_holds() {
        let err = store(
            r#"
            [objects.ssh]
            path = ["/keys/ssh"]
            [identities.me]
            [identities."me/agent"]
            grants = ["ssh"]
        "#,
        )
        .err()
        .unwrap();
        assert!(err.contains("its parent 'me' lacks"), "{err}");
    }

    #[test]
    fn a_child_needs_its_parent() {
        let err = store("[identities.\"a/b\"]\n").err().unwrap();
        assert!(err.contains("no identity 'a' above it"), "{err}");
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

    #[test]
    fn paths_must_be_absolute_without_dot_dot() {
        for path in ["keys", "/a/../b", "~user/x"] {
            let text = format!("[objects.s]\npath = [\"/ok\", \"{path}\"]\n");
            assert!(store(&text).is_err(), "{path}");
        }
        assert!(store("[objects.s]\npath = [\"~/.ssh\"]\n").is_ok());
        assert!(store("[objects.s]\n").is_err());
    }

    #[test]
    fn env_must_be_a_variable_name() {
        for env in ["", "1X", "A-B"] {
            let text = format!("[objects.s]\nenv = [\"OK\", \"{env}\"]\n");
            assert!(store(&text).is_err(), "{env:?}");
        }
    }

    #[test]
    fn granted_comes_from_the_store_on_the_host() {
        let s = store(STORE).unwrap();
        assert_eq!(s.granted("me", None, &[]).unwrap(), ["ssh", "token"]);
        assert_eq!(s.granted("me/agent", None, &[]).unwrap(), ["token"]);
        assert!(s.granted("nobody", None, &[]).is_err());
    }

    #[test]
    fn a_run_is_allowed_what_the_parent_holds() {
        let s = store(STORE).unwrap();
        assert_eq!(
            s.granted("me/agent", None, &split_list("ssh")).unwrap(),
            ["token", "ssh"]
        );
        assert_eq!(
            s.granted("me/agent", None, &split_list("token")).unwrap(),
            ["token"]
        );
        assert!(s.granted("me/agent", None, &split_list("other")).is_err());
        assert!(s.granted("me/agent", None, &split_list("nothing")).is_err());
        assert_eq!(
            s.granted("me", None, &split_list("other")).unwrap(),
            ["ssh", "token", "other"]
        );
    }

    #[test]
    fn granted_never_exceeds_the_caller() {
        let s = store(STORE).unwrap();
        let caller = split_list("token");
        assert!(s.granted("me", Some(&caller), &[]).is_err());
        assert_eq!(
            s.granted("sub", Some(&caller), &split_list("token"))
                .unwrap(),
            ["token"]
        );
        assert!(s.granted("sub", Some(&caller), &[]).unwrap().is_empty());
        assert!(s.granted("sub", Some(&caller), &split_list("ssh")).is_err());
    }

    #[test]
    fn a_view_opens_held_paths_and_hides_the_rest() {
        let s = store(STORE).unwrap();
        let g = s.view(&split_list("token"));
        assert!(g.open.is_empty());
        assert_eq!(
            g.hidden,
            [PathBuf::from("/keys/ssh"), PathBuf::from("/keys/gpg")]
        );
        assert_eq!(g.env, ["TOKEN", "TOKEN_URL"]);
        let g = s.view(&split_list("ssh,token"));
        assert_eq!(
            g.open,
            [PathBuf::from("/keys/ssh"), PathBuf::from("/keys/gpg")]
        );
        assert!(g.hidden.is_empty());
    }
}
