//! The `identity` command: manage the identities in the identity store and
//! the grants each holds.

use std::{env, process::ExitCode};

use crate::{
    identity::{Grant, Identity, Store, check_identity_name, parent_of},
    opts::{IdentityAction, IdentityAddCmd, IdentityGrantCmd, IdentityRevokeCmd, IdentityRmCmd},
};

/// Entry point for `chimera identity`.
pub fn command(action: IdentityAction) -> ExitCode {
    let result = match action {
        IdentityAction::List(_) => list(),
        IdentityAction::Add(IdentityAddCmd { name, grants }) => add(&name, &grants),
        IdentityAction::Rm(IdentityRmCmd { name }) => rm(&name),
        IdentityAction::Grant(IdentityGrantCmd { name, grants }) => grant(&name, &grants),
        IdentityAction::Revoke(IdentityRevokeCmd { name, grants }) => revoke(&name, &grants),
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
    let width = store
        .identities
        .keys()
        .map(|n| n.len() + 2 * n.matches('/').count())
        .max()
        .unwrap_or(0);
    print_below(&store, None, width);
    Ok(())
}

fn print_below(store: &Store, parent: Option<&str>, width: usize) {
    for (name, identity) in &store.identities {
        if parent_of(name) == parent {
            let indent = "  ".repeat(name.matches('/').count());
            let label = format!("{indent}{name}");
            println!("{label:width$}   {}", identity.grants.join(" "));
            print_below(store, Some(name), width);
        }
    }
}

fn add(name: &str, grants: &[String]) -> Result<(), String> {
    check_identity_name(name)?;
    let mut store = Store::load()?;
    if store.identities.contains_key(name) {
        return Err(format!("identity '{name}' already exists"));
    }
    store
        .identities
        .insert(name.to_string(), Identity::default());
    add_grants(&mut store, name, grants)?;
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

fn grant(name: &str, grants: &[String]) -> Result<(), String> {
    let mut store = Store::load()?;
    add_grants(&mut store, name, grants)?;
    store.save()
}

/// Add `grants` to `name`, each only if its parent holds it.
fn add_grants(store: &mut Store, name: &str, grants: &[String]) -> Result<(), String> {
    let above = parent_of(name).map(|p| store.grants_of(p)).transpose()?;
    let have = store.grants_of(name)?;
    let mut added = Vec::new();
    for grant in store.parse_grants(grants)? {
        if let (Some(above), Some(parent)) = (&above, parent_of(name))
            && !store.covers(above, &grant)
        {
            return Err(format!(
                "'{name}' cannot be granted '{grant}': '{parent}' is not"
            ));
        }
        if !have.contains(&grant) && !added.contains(&grant) {
            added.push(grant);
        }
    }
    store.view(&[have, added.clone()].concat())?;
    let identity = store
        .identities
        .get_mut(name)
        .expect("checked by grants_of");
    identity.grants.extend(added.iter().map(Grant::to_string));
    Ok(())
}

/// Take `grants` away from `name`, and from the identities below it
/// whatever their parent no longer holds.
fn revoke(name: &str, grants: &[String]) -> Result<(), String> {
    let mut store = Store::load()?;
    let gone = store.parse_grants(grants)?;
    let have = store.grants_of(name)?;
    if let Some(g) = gone.iter().find(|g| !have.contains(g)) {
        return Err(format!("'{name}' is not granted '{g}'"));
    }
    keep_only(&mut store, name, |_, g| !gone.contains(g));
    let below: Vec<String> = store
        .identities
        .keys()
        .filter(|n| n.len() > name.len() && crate::identity::is_at_or_below(n, name))
        .cloned()
        .collect();
    // Parents sort before their children, so each child is checked against
    // its parent's grants as they now stand.
    for child in below {
        let parent = parent_of(&child)
            .expect("below another identity")
            .to_string();
        let above = store.grants_of(&parent)?;
        keep_only(&mut store, &child, |store, g| store.covers(&above, g));
    }
    store.save()
}

/// Keep only the grants of `name` that `keep` accepts, saying which go.
fn keep_only(store: &mut Store, name: &str, keep: impl Fn(&Store, &Grant) -> bool) {
    let grants = store.grants_of(name).expect("a valid store");
    let (kept, dropped): (Vec<Grant>, Vec<Grant>) =
        grants.into_iter().partition(|g| keep(store, g));
    for g in &dropped {
        eprintln!("chimera: revoked '{g}' from '{name}'");
    }
    let identity = store.identities.get_mut(name).expect("a valid store");
    identity.grants = kept.iter().map(Grant::to_string).collect();
}

/// Outside a run there is nothing to show: stay silent and let the exit
/// status say so, so that a script can test for it.
fn show() -> ExitCode {
    match env::var("CHIMERA_GRANTS") {
        Ok(grants) => {
            let name = env::var("CHIMERA_IDENTITY").unwrap_or_else(|_| "(unnamed)".into());
            println!("{name}   {}", grants.replace(',', " "));
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::FAILURE,
    }
}
