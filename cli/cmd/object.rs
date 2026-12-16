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
    for (name, object) in &store.objects {
        let path = object
            .path
            .as_ref()
            .map(|p| format!(" path={p}"))
            .unwrap_or_default();
        let env = object
            .env
            .as_ref()
            .map(|e| format!(" env={e}"))
            .unwrap_or_default();
        println!("{name}{path}{env}");
    }
    Ok(())
}

fn add(ObjectAddCmd { path, env, name }: ObjectAddCmd) -> Result<(), String> {
    if path.is_none() && env.is_none() {
        return Err("an object needs --path, --env, or both".into());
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
