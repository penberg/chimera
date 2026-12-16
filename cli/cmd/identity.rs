//! The `identity` command: manage the identities in the identity store.

use std::{env, process::ExitCode};

use crate::{
    identity::{self, Store, split_list},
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
    print_children(&store, None, 0);
    Ok(())
}

fn print_children(store: &Store, parent: Option<&String>, depth: usize) {
    for (name, id) in &store.identities {
        if id.parent.as_ref() == parent {
            println!("{}{name}: {}", "  ".repeat(depth), id.grants.join(","));
            print_children(store, Some(name), depth + 1);
        }
    }
}

fn add(
    IdentityAddCmd {
        parent,
        grants,
        name,
    }: IdentityAddCmd,
) -> Result<(), String> {
    let mut store = Store::load()?;
    if store.identities.contains_key(&name) {
        return Err(format!("identity '{name}' already exists"));
    }
    let id = identity::Identity {
        parent,
        grants: split_list(&grants),
    };
    store.identities.insert(name, id);
    store.save()
}

fn rm(name: &str) -> Result<(), String> {
    let mut store = Store::load()?;
    if let Some((child, _)) = store
        .identities
        .iter()
        .find(|(_, id)| id.parent.as_deref() == Some(name))
    {
        return Err(format!("identity '{name}' is the parent of '{child}'"));
    }
    store
        .identities
        .remove(name)
        .ok_or(format!("unknown identity '{name}'"))?;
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
