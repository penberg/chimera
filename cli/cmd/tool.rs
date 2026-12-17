//! The `tool` command: manage the tools in the identity store.

use std::{
    env,
    io::{self, IsTerminal},
    process::ExitCode,
};

use crate::{
    identity::{Grant, Store, Tool, expand_one},
    opts::{ToolAction, ToolAddCmd, ToolRmCmd, ToolShowCmd},
};

/// Entry point for `chimera tool`.
pub fn command(action: ToolAction) -> ExitCode {
    let result = match action {
        ToolAction::List(_) => list(),
        ToolAction::Show(ToolShowCmd { name }) => show(&name),
        ToolAction::Add(cmd) => add(cmd),
        ToolAction::Rm(ToolRmCmd { name }) => rm(&name),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("chimera: {err}");
            ExitCode::FAILURE
        }
    }
}

fn list() -> Result<(), String> {
    let store = Store::load()?;
    for name in store.tools.keys() {
        println!("{name}");
    }
    Ok(())
}

fn show(name: &str) -> Result<(), String> {
    let store = Store::load()?;
    let tool = store
        .tools
        .get(name)
        .ok_or(format!("no tool '{name}' (see `chimera tool list`)"))?;
    let color = io::stdout().is_terminal()
        && env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        && env::var_os("TERM").is_none_or(|t| t != "dumb");
    print!("{}", describe(name, tool, color));
    Ok(())
}

const BOLD: &str = "1";
const DIM: &str = "2";

/// The columns a list of paths may take before it continues on a new line.
const WIDTH: usize = 72;

/// Say what a run granted the tool can do, and mark what this host does not
/// have.
fn describe(name: &str, tool: &Tool, color: bool) -> String {
    let paint = |code: &str, text: &str| match color {
        true => format!("\x1b[{code}m{text}\x1b[0m"),
        false => text.to_string(),
    };
    let written = |part: &str| match part.strip_prefix("env:") {
        Some(var) => format!("${var}"),
        None => part.to_string(),
    };
    let missing = |part: &str| match part.starts_with("env:") {
        _ if Tool::has(part) => None,
        true => Some("not set"),
        false => Some("not found"),
    };

    let mut out = match tool.found() {
        true => format!(
            "{} is on this host. A sandbox allowed it can:\n\n",
            paint(BOLD, name)
        ),
        false => format!("A sandbox allowed {} can:\n\n", paint(BOLD, name)),
    };
    let mut row = |verb: &str, lines: Vec<String>| {
        for (i, line) in lines.iter().enumerate() {
            let verb = if i == 0 { verb } else { "" };
            out.push_str(&format!("  {verb:4}  {line}\n"));
        }
    };

    let commands = commands(&tool.program);
    if !commands.is_empty() {
        row("run", vec![commands.join(", ")]);
    }

    let mut lines: Vec<String> = Vec::new();
    for part in &tool.config {
        let mut text = written(part);
        if let Some(why) = missing(part) {
            text.push_str(&format!(" ({why})"));
        }
        match lines.last_mut() {
            Some(line) if line.len() + 2 + text.len() <= WIDTH => {
                line.push_str("  ");
                line.push_str(&text);
            }
            _ => lines.push(text),
        }
    }
    row("use", lines);

    let secrets = &tool.secrets;
    let width = secrets.iter().map(|p| written(p).len()).max().unwrap_or(0);
    let lines = secrets
        .iter()
        .map(|part| {
            let note = match missing(part) {
                Some(why) => format!("(secret, {why})"),
                None => "(secret)".to_string(),
            };
            format!("{:width$}  {}", written(part), paint(DIM, &note))
        })
        .collect();
    row("read", lines);

    let command = format!("$ chimera run --allow {name}");
    out.push_str(&format!("\n{}\n", paint(DIM, &command)));
    out
}

/// What a tool's program parts let a run start: programs by name, and a
/// directory of programs as `bin/*`. The files a program only loads are
/// left out, unless there is nothing else to name.
fn commands(parts: &[String]) -> Vec<String> {
    let mut commands = Vec::new();
    for part in parts {
        let path = expand_one(part);
        let command = match (path.is_dir(), path.file_name()) {
            (true, Some(dir)) if dir == "bin" => format!("{part}/*"),
            (true, _) => continue,
            (false, Some(file)) => file.to_string_lossy().into_owned(),
            (false, None) => continue,
        };
        if !commands.contains(&command) {
            commands.push(command);
        }
    }
    if commands.is_empty() {
        return parts.to_vec();
    }
    commands
}

fn add(cmd: ToolAddCmd) -> Result<(), String> {
    let ToolAddCmd {
        name,
        program,
        config,
        secret,
    } = cmd;
    let mut store = Store::load()?;
    if store.tools.contains_key(&name) {
        return Err(format!("tool '{name}' already exists"));
    }
    let tool = Tool {
        program: parts(&program)?,
        config: parts(&config)?,
        secrets: parts(&secret)?,
    };
    store.tools.insert(name, tool);
    store.save()
}

/// Parts are written as they are granted: a relative path is taken against
/// the current directory.
fn parts(texts: &[String]) -> Result<Vec<String>, String> {
    texts
        .iter()
        .map(|text| match Grant::parse(text)? {
            Grant::Named(_) => Err(format!(
                "'{text}' is neither a path, which starts with /, ~/ or ./, nor env:NAME"
            )),
            part => Ok(part.to_string()),
        })
        .collect()
}

fn rm(name: &str) -> Result<(), String> {
    let mut store = Store::load()?;
    if let Some((holder, _)) = store
        .identities
        .iter()
        .find(|(_, id)| id.grants.iter().any(|g| g == name))
    {
        return Err(format!("tool '{name}' is granted to identity '{holder}'"));
    }
    store
        .tools
        .remove(name)
        .ok_or(format!("no tool '{name}'"))?;
    store.save()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_is_described_by_what_a_run_can_do_with_it() {
        let owned = |parts: &[&str]| parts.iter().map(|p| p.to_string()).collect();
        let tool = Tool {
            program: owned(&["/nowhere/bin/deploy"]),
            config: owned(&["/"]),
            secrets: owned(&["/nowhere/token", "env:CHIMERA_TEST_UNSET"]),
        };
        assert_eq!(
            describe("deploy", &tool, false),
            "deploy is on this host. A sandbox allowed it can:\n\
             \n\
             \x20 run   deploy\n\
             \x20 use   /\n\
             \x20 read  /nowhere/token       (secret, not found)\n\
             \x20       $CHIMERA_TEST_UNSET  (secret, not set)\n\
             \n\
             $ chimera run --allow deploy\n"
        );
        assert!(describe("deploy", &tool, true).contains("\x1b[1mdeploy\x1b[0m"));
    }
}
