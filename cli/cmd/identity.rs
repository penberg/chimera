//! The `identity` command: manage the identities in the identity store.

use std::{env, process::ExitCode};

use crate::{
    identity::{Identity, Store, check_identity_name, parent_of, split_list},
    opts::{IdentityAction, IdentityAddCmd, IdentityRmCmd},
};

/// Entry point for `chimera identity`.
pub fn command(action: IdentityAction) -> ExitCode {
    let result = match action {
        IdentityAction::List(_) => list(),
        IdentityAction::Add(cmd) => add(cmd),
        IdentityAction::Rm(IdentityRmCmd { name }) => rm(&name),
        IdentityAction::Show(_) => return show(),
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
    print_below(&store, None);
    Ok(())
}

fn print_below(store: &Store, parent: Option<&str>) {
    for (name, identity) in &store.identities {
        if parent_of(name) == parent {
            let indent = "  ".repeat(name.matches('/').count());
            println!("{indent}{name}: {}", identity.grants.join(","));
            print_below(store, Some(name));
        }
    }
}

fn add(IdentityAddCmd { grants, name }: IdentityAddCmd) -> Result<(), String> {
    check_identity_name(&name)?;
    let mut store = Store::load()?;
    if store.identities.contains_key(&name) {
        return Err(format!("identity '{name}' already exists"));
    }
    let identity = Identity {
        grants: split_list(&grants),
    };
    store.identities.insert(name, identity);
    store.save()
}

fn rm(name: &str) -> Result<(), String> {
    let mut store = Store::load()?;
    if let Some(child) = store.identities.keys().find(|n| parent_of(n) == Some(name)) {
        return Err(format!(
            "identity '{name}' has '{child}' below it; remove that first"
        ));
    }
    store
        .identities
        .remove(name)
        .ok_or(format!("no identity '{name}'"))?;
    store.save()
}

/// Outside a run as an identity there is nothing to show: stay silent and
/// let the exit status say so, so that a script can test for it.
fn show() -> ExitCode {
    match env::var("CHIMERA_IDENTITY") {
        Ok(name) => {
            let objects = env::var("CHIMERA_GRANTS").unwrap_or_default();
            println!("{name}: {objects}");
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::FAILURE,
    }
}
