//! The tools Chimera knows without being told, and where each keeps its
//! parts on this host.

use std::{
    collections::BTreeMap,
    env, fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
};

use crate::identity::{Tool, home, tidy};

/// Where a tool keeps its parts by default. Its program is also looked up
/// by name on `PATH`.
struct Known {
    name: &'static str,
    program: &'static [&'static str],
    config: &'static [&'static str],
    secrets: &'static [&'static str],
}

const KNOWN: &[Known] = &[
    Known {
        name: "aws",
        program: &[],
        config: &["~/.aws", "env:AWS_PROFILE", "env:AWS_REGION"],
        secrets: &[
            "~/.aws/credentials",
            "~/.aws/sso/cache",
            "~/.aws/cli/cache",
            "env:AWS_ACCESS_KEY_ID",
            "env:AWS_SECRET_ACCESS_KEY",
            "env:AWS_SESSION_TOKEN",
        ],
    },
    Known {
        name: "cargo",
        program: &["~/.cargo/bin", "~/.rustup"],
        config: &["~/.cargo"],
        secrets: &[
            "~/.cargo/credentials.toml",
            "~/.cargo/credentials",
            "env:CARGO_REGISTRY_TOKEN",
        ],
    },
    Known {
        name: "claude",
        program: &["~/.local/share/claude"],
        config: &["~/.claude", "~/.local/state/claude", "~/.cache/claude"],
        secrets: &[
            "~/.claude/.credentials.json",
            // Holds the environment of MCP servers, tokens included.
            "~/.claude.json",
            "env:ANTHROPIC_API_KEY",
            "env:ANTHROPIC_AUTH_TOKEN",
            "env:CLAUDE_CODE_OAUTH_TOKEN",
        ],
    },
    Known {
        name: "codex",
        program: &[],
        config: &["~/.codex"],
        secrets: &[
            "~/.codex/auth.json",
            "env:OPENAI_API_KEY",
            "env:CODEX_API_KEY",
        ],
    },
    Known {
        name: "docker",
        program: &[],
        config: &["~/.docker"],
        secrets: &["~/.docker/config.json"],
    },
    Known {
        name: "gcloud",
        program: &[],
        config: &[],
        secrets: &["~/.config/gcloud"],
    },
    Known {
        name: "gemini",
        program: &[],
        config: &["~/.gemini"],
        secrets: &[
            "~/.gemini/oauth_creds.json",
            "~/.gemini/.env",
            "env:GEMINI_API_KEY",
            "env:GOOGLE_API_KEY",
        ],
    },
    Known {
        name: "gh",
        program: &[],
        config: &["~/.config/gh"],
        secrets: &["~/.config/gh/hosts.yml", "env:GH_TOKEN", "env:GITHUB_TOKEN"],
    },
    Known {
        name: "git",
        program: &[],
        config: &["~/.gitconfig", "~/.config/git"],
        secrets: &["~/.git-credentials", "~/.config/git/credentials"],
    },
    Known {
        name: "gpg",
        program: &[],
        config: &[],
        secrets: &["~/.gnupg"],
    },
    Known {
        name: "kubectl",
        program: &[],
        config: &[],
        secrets: &["~/.kube"],
    },
    Known {
        name: "npm",
        program: &[],
        config: &["~/.npm"],
        secrets: &["~/.npmrc", "env:NPM_TOKEN", "env:NODE_AUTH_TOKEN"],
    },
    Known {
        name: "opencode",
        program: &["~/.opencode/bin"],
        config: &[
            "~/.config/opencode",
            "~/.local/share/opencode",
            "~/.local/state/opencode",
            "~/.cache/opencode",
        ],
        secrets: &["~/.local/share/opencode/auth.json"],
    },
    Known {
        name: "ssh",
        program: &[],
        config: &[],
        secrets: &["~/.ssh"],
    },
];

/// Every known tool, found on this host or not: the secrets of one that is
/// not are still protected, so that a run cannot create them.
pub fn probe() -> BTreeMap<String, Tool> {
    let owned = |parts: &[&str]| parts.iter().map(|p| p.to_string()).collect::<Vec<_>>();
    KNOWN
        .iter()
        .map(|known| {
            let mut program = owned(known.program);
            for path in locate(known.name) {
                let path = tidy(&path.to_string_lossy());
                if !program.contains(&path) {
                    program.push(path);
                }
            }
            let all = program.clone();
            program.retain(|p| {
                !all.iter()
                    .any(|above| above != p && Path::new(p).starts_with(above))
            });
            let tool = Tool {
                program,
                config: owned(known.config),
                secrets: owned(known.secrets),
            };
            (known.name.to_string(), tool)
        })
        .collect()
}

/// The program `name` on `PATH` and what it needs to start: each symlink
/// on the way to the real file, the npm package that holds it, and the
/// interpreter of a script.
fn locate(name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if let Some(program) = which(name) {
        follow(program, &mut found);
        let file = found.last().expect("follow keeps its start").clone();
        found.extend(npm_package(&file));
        if let Some(interpreter) = interpreter(&file) {
            found.extend(virtualenv(&interpreter));
            follow(interpreter, &mut found);
        }
    }
    found
}

pub fn which(name: &str) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|path| {
            fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// Add `path`, and while it is a symlink, what it points at.
fn follow(mut path: PathBuf, found: &mut Vec<PathBuf>) {
    // As many links as Linux follows before it gives up with ELOOP.
    for _ in 0..40 {
        found.push(path.clone());
        let Ok(target) = fs::read_link(&path) else {
            return;
        };
        let target = path.parent().unwrap_or(Path::new("/")).join(target);
        let (Some(dir), Some(file)) = (target.parent(), target.file_name()) else {
            return;
        };
        let Ok(dir) = fs::canonicalize(dir) else {
            return;
        };
        path = dir.join(file);
    }
}

/// The package directory of a program npm installed:
/// `node_modules/<name>`, or `node_modules/@<scope>/<name>`.
fn npm_package(file: &Path) -> Option<PathBuf> {
    let mut package = PathBuf::new();
    let mut parts = file.components();
    for part in parts.by_ref() {
        package.push(part);
        if part == Component::Normal("node_modules".as_ref()) {
            let name = parts.next()?;
            package.push(name);
            if name.as_os_str().to_string_lossy().starts_with('@') {
                package.push(parts.next()?);
            }
            return Some(package);
        }
    }
    None
}

/// The interpreter a script's `#!` line names, looked up on `PATH` if the
/// line goes through `env`.
fn interpreter(file: &Path) -> Option<PathBuf> {
    let mut head = Vec::new();
    fs::File::open(file)
        .ok()?
        .take(512)
        .read_to_end(&mut head)
        .ok()?;
    let line = head.strip_prefix(b"#!")?.split(|b| *b == b'\n').next()?;
    let mut words = std::str::from_utf8(line).ok()?.split_whitespace();
    let first = Path::new(words.next()?);
    if first.file_name()? == "env" {
        return which(words.find(|w| !w.starts_with('-') && !w.contains('='))?);
    }
    first.is_absolute().then(|| first.to_path_buf())
}

/// The Python virtual environment `interpreter` belongs to, and the
/// installation it was made from, which holds the standard library.
fn virtualenv(interpreter: &Path) -> Vec<PathBuf> {
    let Some(root) = interpreter.parent().and_then(Path::parent) else {
        return Vec::new();
    };
    let Ok(config) = fs::read_to_string(root.join("pyvenv.cfg")) else {
        return Vec::new();
    };
    let base = config
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(key, _)| key.trim() == "home")
        .and_then(|(_, bin)| Path::new(bin.trim()).parent().map(Path::to_path_buf))
        // An interpreter in ~/bin or ~/.local/bin has no directory of its
        // own to show.
        .filter(|base| *base != home() && *base != home().join(".local"));
    [Some(root.to_path_buf()), base]
        .into_iter()
        .flatten()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_tools_are_valid() {
        for (name, tool) in probe() {
            tool.validate(&name).unwrap();
        }
        assert!(KNOWN.is_sorted_by_key(|k| k.name));
    }

    #[test]
    fn an_npm_package_is_found_from_its_program() {
        let package = |p: &str| npm_package(Path::new(p));
        assert_eq!(
            package("/n/lib/node_modules/@openai/codex/bin/codex.js"),
            Some("/n/lib/node_modules/@openai/codex".into())
        );
        assert_eq!(
            package("/n/lib/node_modules/npm/bin/npm-cli.js"),
            Some("/n/lib/node_modules/npm".into())
        );
        assert_eq!(package("/usr/bin/gh"), None);
    }

    #[test]
    fn a_script_in_a_virtualenv_brings_its_interpreter() {
        let dir = env::temp_dir().join(format!("chimera-tools-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for sub in ["venv/bin", "python-3/bin"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let dir = fs::canonicalize(&dir).unwrap();
        let python = dir.join("venv/bin/python");
        fs::write(dir.join("python-3/bin/python3"), "").unwrap();
        std::os::unix::fs::symlink("../../python-3/bin/python3", &python).unwrap();
        fs::write(
            dir.join("venv/pyvenv.cfg"),
            format!("home = {}/python-3/bin\n", dir.display()),
        )
        .unwrap();
        let script = dir.join("venv/bin/aws");
        fs::write(&script, format!("#!{}\n", python.display())).unwrap();

        assert_eq!(interpreter(&script), Some(python.clone()));
        assert_eq!(
            virtualenv(&python),
            [dir.join("venv"), dir.join("python-3")]
        );
        let mut found = Vec::new();
        follow(python.clone(), &mut found);
        assert_eq!(found, [python, dir.join("python-3/bin/python3")]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
