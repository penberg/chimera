//! The `tool` command: manage the tools in the identity store.

use std::process::ExitCode;

use crate::{
    identity::{Grant, Store, Tool},
    opts::{ToolAction, ToolAddCmd, ToolRmCmd},
};

/// Entry point for `chimera tool`.
pub fn command(action: ToolAction) -> ExitCode {
    let result = match action {
        ToolAction::List(_) => list(),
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
    let width = store.tools.keys().map(String::len).max().unwrap_or(0);
    for (name, tool) in &store.tools {
        let parts: Vec<String> = [&tool.program, &tool.config, &tool.secrets]
            .into_iter()
            .flatten()
            .map(|p| match p.strip_prefix("env:") {
                Some(var) => format!("${var}"),
                None => p.clone(),
            })
            .collect();
        println!("{name:width$}   {}", parts.join("  "));
    }
    Ok(())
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
