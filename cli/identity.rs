//! The identity store: the tools on this host that a run may be granted,
//! and the identities that hold grants of them.
//!
//! ```toml
//! [tools.deploy]
//! program = ["~/bin/deploy"]
//! config = ["~/.config/deploy"]
//! secrets = ["~/.config/deploy/token", "env:DEPLOY_TOKEN"]
//!
//! [identities.agent]
//! grants = ["deploy", "claude", "~/.cargo"]
//!
//! [identities."agent/tests"]
//! grants = ["~/.cargo"]
//! ```
//!
//! A tool is a program with its configuration and its secrets, each a list
//! of host paths and `env:NAME` variables. Chimera knows some tools
//! already, such as `claude` above; one in the store replaces the known
//! tool of the same name. A grant names a tool, or writes out a path or a
//! variable. An identity's name is its place in a tree, `agent/tests` being
//! a child of `agent`, and a child holds nothing its parent does not. The
//! secrets of a tool are hidden from every run that is not granted it, even
//! inside a path the run is granted; its other parts are ordinary paths.
//! The store holds no values: a variable's value comes from the environment
//! a run starts in.

use std::{
    collections::BTreeMap,
    env, fmt, fs, io,
    path::{Component, Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::tools;

#[derive(Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub program: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config: Vec<String>,
    /// Hidden from every run that is not granted the tool.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
}

impl Tool {
    fn parts(&self) -> impl Iterator<Item = &String> {
        self.program.iter().chain(&self.config).chain(&self.secrets)
    }

    fn paths(&self) -> impl Iterator<Item = &String> {
        self.parts().filter(|p| !p.starts_with("env:"))
    }

    fn secret_paths(&self) -> impl Iterator<Item = &String> {
        self.secrets.iter().filter(|p| !p.starts_with("env:"))
    }

    fn vars(&self) -> impl Iterator<Item = &str> {
        self.parts().filter_map(|p| p.strip_prefix("env:"))
    }

    /// Whether this host has any of the tool's files.
    pub fn found(&self) -> bool {
        self.paths().any(|p| Tool::has(p))
    }

    /// Whether this host has a part: the path exists, or the variable is
    /// set.
    pub fn has(part: &str) -> bool {
        match part.strip_prefix("env:") {
            Some(var) => env::var_os(var).is_some(),
            None => expand_one(part).exists(),
        }
    }

    pub fn validate(&self, name: &str) -> Result<(), String> {
        check_name(name).map_err(|e| format!("tool {e}"))?;
        if self.parts().next().is_none() {
            return Err(format!(
                "tool '{name}' has no program, configuration or secret"
            ));
        }
        self.parts()
            .try_for_each(|part| match part.strip_prefix("env:") {
                Some(var) => check_var(var),
                None => check_path(part),
            })
            .map_err(|e| format!("tool '{name}': {e}"))
    }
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
    pub tools: BTreeMap<String, Tool>,
    #[serde(default)]
    pub identities: BTreeMap<String, Identity>,
    /// The tools Chimera knows without the store.
    #[serde(skip)]
    pub known: BTreeMap<String, Tool>,
}

/// What a grant names, decided by how it is written.
#[derive(Clone, Debug, PartialEq)]
pub enum Grant {
    /// A plain word: a tool.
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
        check_name(text).map_err(|e| format!("tool {e}"))?;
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
    /// The secret paths of the tools it is not granted. These stay hidden
    /// even inside a granted path.
    pub hidden: Vec<PathBuf>,
    /// The environment variables it is granted.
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
        let mut store: Store = toml::from_str(&text).map_err(|e| {
            let hint = if text.contains("[objects") {
                "\nobjects are now tools: write [tools.NAME] with program, config and secrets, \
                 or drop the entry if `chimera tool list` already knows the tool"
            } else {
                ""
            };
            format!("{}: {e}{hint}", path.display())
        })?;
        store.known = tools::probe();
        store.validate()?;
        Ok(store)
    }

    /// Every tool by name. One in the store replaces a known one.
    pub fn tools(&self) -> BTreeMap<&str, &Tool> {
        self.known
            .iter()
            .chain(&self.tools)
            .map(|(name, tool)| (name.as_str(), tool))
            .collect()
    }

    /// Whether `name` is a known tool that this host does not have.
    pub fn known_but_absent(&self, name: &str) -> bool {
        !self.tools.contains_key(name) && self.known.get(name).is_some_and(|t| !t.found())
    }

    pub fn tool(&self, name: &str) -> Option<&Tool> {
        self.tools.get(name).or_else(|| self.known.get(name))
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
        for (name, tool) in &self.tools {
            tool.validate(name)?;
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

    /// Read grants as written, each naming a tool that exists if it names one.
    pub fn parse_grants(&self, texts: &[String]) -> Result<Vec<Grant>, String> {
        texts
            .iter()
            .map(|text| {
                let grant = Grant::parse(text)?;
                match &grant {
                    Grant::Named(name) if self.tool(name).is_none() => {
                        Err(format!("no tool '{name}' (see `chimera tool list`)"))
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

    /// Whether holding `held` includes `grant`. A tool is included
    /// only by its own name: its secrets are hidden from any run not granted
    /// it, whatever paths that run holds. A path is included by a path, or
    /// a tool's path, it lies under, and a variable by the same variable.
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
                .tool(name)
                .map_or(Vec::new(), |t| t.paths().cloned().collect()),
            Grant::Env(_) => Vec::new(),
        })
    }

    fn vars<'a>(&'a self, held: &'a [Grant]) -> impl Iterator<Item = String> + 'a {
        held.iter().flat_map(move |g| match g {
            Grant::Env(var) => vec![var.clone()],
            Grant::Named(name) => self
                .tool(name)
                .map_or(Vec::new(), |t| t.vars().map(String::from).collect()),
            Grant::Path(_) => Vec::new(),
        })
    }

    /// What a run holding `grants` sees: the paths and variables it is
    /// granted, without the secrets of every tool it is not. Refused if a
    /// granted path is itself such a secret, since it would stay hidden.
    pub fn view(&self, grants: &[Grant]) -> Result<View, String> {
        let granted = |name: &str| {
            grants
                .iter()
                .any(|g| matches!(g, Grant::Named(n) if n == name))
        };
        // Two tools may share a secret, and either one shows it.
        let shared: Vec<PathBuf> = self
            .tools()
            .iter()
            .filter(|(name, _)| granted(name))
            .flat_map(|(_, tool)| tool.secret_paths().flat_map(|p| expand(p)))
            .collect();
        let held: Vec<(String, Vec<PathBuf>)> = self
            .paths(grants)
            .map(|p| {
                let paths = expand(&p);
                (p, paths)
            })
            .collect();
        let mut hidden = Vec::new();
        for (name, tool) in self.tools() {
            if granted(name) {
                continue;
            }
            for secret in tool.secret_paths().flat_map(|p| expand(p)) {
                if shared.iter().any(|s| secret.starts_with(s)) {
                    continue;
                }
                if let Some((path, _)) = held
                    .iter()
                    .find(|(_, paths)| paths.iter().any(|p| p.starts_with(&secret)))
                {
                    return Err(format!(
                        "'{path}' is a secret of the tool '{name}', so grant '{name}' instead"
                    ));
                }
                hidden.push(secret);
            }
        }
        let mut env: Vec<String> = self.vars(grants).collect();
        env.sort();
        env.dedup();
        Ok(View {
            open: held.into_iter().flat_map(|(_, paths)| paths).collect(),
            hidden,
            env,
        })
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
pub fn tidy(path: &str) -> String {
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
pub fn expand_one(p: &str) -> PathBuf {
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
        [tools.ssh]
        secrets = ["/keys/ssh"]
        [tools.token]
        secrets = ["env:TOKEN"]
        [tools.cache]
        program = ["/bin/cache"]
        config = ["/cache"]
        secrets = ["/cache/key"]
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
            ("ssh", "a tool the parent lacks"),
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
    fn a_tool_is_covered_only_by_its_name() {
        let s = store(STORE).unwrap();
        assert!(!s.covers(&grants("/"), &Grant::Named("ssh".into())));
        assert!(s.covers(&grants("ssh"), &Grant::Named("ssh".into())));
        assert!(s.covers(&grants("ssh"), &Grant::Path("/keys/ssh/id".into())));
    }

    #[test]
    fn tools_need_a_valid_path_or_variable() {
        assert!(store("[tools.t]\n").is_err());
        for part in ["keys", "/a/../b", "~user/x", "env:", "env:1X", "env:A-B"] {
            for kind in ["program", "config", "secrets"] {
                let text = format!("[tools.t]\n{kind} = [\"{part}\"]\n");
                assert!(store(&text).is_err(), "{kind} {part}");
            }
        }
        assert!(store("[identities.agent]\ngrants = [\"nothing\"]\n").is_err());
    }

    #[test]
    fn a_view_opens_what_is_granted_and_hides_other_secrets() {
        let s = store(STORE).unwrap();
        let v = s.view(&grants("token,/data")).unwrap();
        assert_eq!(v.open, [PathBuf::from("/data")]);
        assert_eq!(
            v.hidden,
            [PathBuf::from("/cache/key"), PathBuf::from("/keys/ssh")]
        );
        assert_eq!(v.env, ["TOKEN"]);
        let v = s.view(&grants("cache,env:X")).unwrap();
        assert_eq!(
            v.open,
            ["/bin/cache", "/cache", "/cache/key"].map(PathBuf::from)
        );
        assert_eq!(v.hidden, [PathBuf::from("/keys/ssh")]);
        assert_eq!(v.env, ["X"]);
    }

    #[test]
    fn a_secret_is_granted_by_its_tool_and_not_by_its_path() {
        let s = store(STORE).unwrap();
        for path in ["/keys/ssh", "/keys/ssh/id"] {
            let err = s.view(&grants(path)).err().unwrap();
            assert!(err.contains("grant 'ssh' instead"), "{err}");
        }
        assert!(s.view(&grants("ssh,/keys/ssh/id")).is_ok());
        let v = s.view(&grants("/keys")).unwrap();
        assert!(v.hidden.contains(&PathBuf::from("/keys/ssh")));
    }

    #[test]
    fn a_secret_two_tools_share_is_shown_by_either() {
        let s = store(&format!(
            "{STORE}\n[tools.git]\nsecrets = [\"/keys/ssh\"]\n"
        ))
        .unwrap();
        for tool in ["git", "ssh"] {
            let v = s.view(&grants(tool)).unwrap();
            assert_eq!(v.hidden, [PathBuf::from("/cache/key")], "{tool}");
        }
    }

    #[test]
    fn a_tool_in_the_store_replaces_a_known_one() {
        let mut s = store(STORE).unwrap();
        for (name, secret) in [("ssh", "/known/ssh"), ("gh", "/known/gh")] {
            let tool = Tool {
                secrets: vec![secret.into()],
                ..Tool::default()
            };
            s.known.insert(name.into(), tool);
        }
        assert_eq!(s.tool("ssh").unwrap().secrets, ["/keys/ssh"]);
        assert_eq!(
            s.view(&[]).unwrap().hidden,
            ["/cache/key", "/known/gh", "/keys/ssh"].map(PathBuf::from)
        );
        assert!(!toml::to_string(&s).unwrap().contains("known"));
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
