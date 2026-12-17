//! The `object` command: manage the objects in the identity store.

use std::process::ExitCode;

use crate::{
    identity::{Grant, Store, Tool},
    opts::{ToolAction, ToolAddCmd, ToolRmCmd},
};

/// Entry point for `chimera object`.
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
        let parts: Vec<String> = tool
            .path
            .iter()
            .cloned()
            .chain(tool.env.iter().map(|v| format!("${v}")))
            .collect();
        println!("{name:width$}   {}", parts.join("  "));
    }
    Ok(())
}

fn add(ToolAddCmd { path, env, name }: ToolAddCmd) -> Result<(), String> {
    if path.is_empty() && env.is_empty() {
        return Err("an object needs a --path, an --env, or both".into());
    }
    let mut store = Store::load()?;
    if store.tools.contains_key(&name) {
        return Err(format!("object '{name}' already exists"));
    }
    // Paths are written as they are granted: a relative one is taken
    // against the current directory.
    let path = path
        .iter()
        .map(|p| match Grant::parse(p)? {
            Grant::Path(p) => Ok(p),
            _ => Err(format!("'{p}' is not a path: start it with /, ~/ or ./")),
        })
        .collect::<Result<_, String>>()?;
    store.tools.insert(name, Tool { path, env });
    store.save()
}

fn rm(name: &str) -> Result<(), String> {
    let mut store = Store::load()?;
    if let Some((holder, _)) = store
        .identities
        .iter()
        .find(|(_, id)| id.grants.iter().any(|g| g == name))
    {
        return Err(format!("object '{name}' is granted to identity '{holder}'"));
    }
    store
        .tools
        .remove(name)
        .ok_or(format!("no object '{name}'"))?;
    store.save()
}
