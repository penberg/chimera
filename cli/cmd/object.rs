//! The `object` command: manage the objects in the identity store.

use std::{collections::BTreeMap, process::ExitCode};

use crate::{
    identity::{Grant, Object, Store},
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
            .chain(object.env.iter().map(|v| match object.env_from.get(v) {
                Some(command) => format!("${v}=$({command})"),
                None => format!("${v}"),
            }))
            .collect();
        println!("{name:width$}   {}", parts.join("  "));
    }
    Ok(())
}

fn add(
    ObjectAddCmd {
        path,
        mut env,
        env_from,
        name,
    }: ObjectAddCmd,
) -> Result<(), String> {
    let env_from = env_from
        .iter()
        .map(|spec| {
            spec.split_once('=')
                .map(|(var, command)| (var.to_string(), command.to_string()))
                .ok_or(format!("--env-from '{spec}' is not NAME=COMMAND"))
        })
        .collect::<Result<BTreeMap<_, _>, String>>()?;
    for var in env_from.keys() {
        if !env.contains(var) {
            env.push(var.clone());
        }
    }
    if path.is_empty() && env.is_empty() {
        return Err("an object needs a --path, an --env, or both".into());
    }
    let mut store = Store::load()?;
    if store.objects.contains_key(&name) {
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
    store.objects.insert(
        name,
        Object {
            path,
            env,
            env_from,
        },
    );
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
        .objects
        .remove(name)
        .ok_or(format!("no object '{name}'"))?;
    store.save()
}
