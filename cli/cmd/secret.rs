//! The `secret` command: manage the secrets in the identity store.

use std::process::ExitCode;

use crate::{
    identity::{self, Store},
    opts::{SecretAction, SecretAddCmd, SecretRmCmd},
};

/// Entry point for `chimera secret`.
pub fn command(action: SecretAction) -> ExitCode {
    let result = match action {
        SecretAction::List(_) => list(),
        SecretAction::Add(cmd) => add(cmd),
        SecretAction::Rm(SecretRmCmd { name }) => rm(&name),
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
    for (name, secret) in &store.secrets {
        let path = secret
            .path
            .as_ref()
            .map(|p| format!(" path={p}"))
            .unwrap_or_default();
        let env = secret
            .env
            .as_ref()
            .map(|e| format!(" env={e}"))
            .unwrap_or_default();
        println!("{name}{path}{env}");
    }
    Ok(())
}

fn add(SecretAddCmd { path, env, name }: SecretAddCmd) -> Result<(), String> {
    if path.is_none() && env.is_none() {
        return Err("a secret needs --path, --env, or both".into());
    }
    let mut store = Store::load()?;
    if store.secrets.contains_key(&name) {
        return Err(format!("secret '{name}' already exists"));
    }
    store.secrets.insert(name, identity::Secret { path, env });
    store.save()
}

fn rm(name: &str) -> Result<(), String> {
    let mut store = Store::load()?;
    if let Some((holder, _)) = store
        .identities
        .iter()
        .find(|(_, id)| id.secrets.iter().any(|s| s == name))
    {
        return Err(format!("secret '{name}' is held by identity '{holder}'"));
    }
    store
        .secrets
        .remove(name)
        .ok_or(format!("unknown secret '{name}'"))?;
    store.save()
}
