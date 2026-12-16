//! The `object` command: manage the objects in the identity store.

use std::process::ExitCode;

use crate::{
    identity::{self, Store},
    opts::{ObjectAction, ObjectAddCmd, ObjectRmCmd},
};

/// Entry point for `chimera object`.
pub fn command(action: ObjectAction) -> ExitCode {
    let result = match action {
        ObjectAction::List(_) => list(),
        ObjectAction::Add(cmd) => add(cmd),
        ObjectAction::Rm(ObjectRmCmd { name }) => rm(&name),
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
    let width = store.objects.keys().map(String::len).max().unwrap_or(0);
    for (name, object) in &store.objects {
        let parts: Vec<String> = object
            .path
            .iter()
            .cloned()
            .chain(object.env.iter().map(|v| format!("${v}")))
            .collect();
        println!("{name:width$}   {}", parts.join("  "));
    }
    Ok(())
}

fn add(ObjectAddCmd { path, env, name }: ObjectAddCmd) -> Result<(), String> {
    if path.is_empty() && env.is_empty() {
        return Err("an object needs a --path, an --env, or both".into());
    }
    let mut store = Store::load()?;
    if store.objects.contains_key(&name) {
        return Err(format!("object '{name}' already exists"));
    }
    store.objects.insert(name, identity::Object { path, env });
    store.save()
}

fn rm(name: &str) -> Result<(), String> {
    let mut store = Store::load()?;
    if let Some((holder, _)) = store
        .identities
        .iter()
        .find(|(_, id)| id.grants.iter().any(|s| s == name))
    {
        return Err(format!("object '{name}' is held by identity '{holder}'"));
    }
    store
        .objects
        .remove(name)
        .ok_or(format!("unknown object '{name}'"))?;
    store.save()
}
