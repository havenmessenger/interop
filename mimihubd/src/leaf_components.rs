//! The components a tracked room's leaves must list (draft-ietf-mls-extensions-11 §5): "A LeafNode in a group is
//! invalid if the app_components or safe_aad component in the GroupContext lists a component that the corresponding
//! component in the LeafNode does not list"; "A Commit is invalid if the GroupContext of the resulting epoch requires a
//! component that a member of the resulting epoch does not list in the corresponding component of its LeafNode"; and
//! "A GroupContext is invalid if its app_data_dictionary extension contains an entry for a component other than
//! app_components and safe_aad that is not listed in app_components."
//!
//! A Commit is held to what it changes, never to what the room already lived with:
//! - each leaf it adds or renews lists every component the resulting GroupContext requires;
//! - each member of the resulting tree lists every component the Commit newly requires;
//! - the resulting GroupContext names every component it newly holds.
//!
//! A room that already holds a leaf missing a requirement, or state for a component it doesn't name, takes every other
//! Commit as before, so no room is left unable to move on. A seed is held to all three in full.

use mimi_core::app_components::{
    decode_component_ids, unnamed_components, unsupported_components, APP_COMPONENTS, SAFE_AAD,
};
use openmls::group::GroupContext;
use openmls::prelude::{LeafNode, StagedCommit};

pub(crate) const LEAF_MISSES_APP_COMPONENT: &str =
    "a leaf does not list in its app_components a component the room requires (mls-extensions-11 §5)";
pub(crate) const LEAF_MISSES_SAFE_AAD: &str =
    "a leaf does not list in its safe_aad a Safe AAD component the room requires (mls-extensions-11 §5)";
pub(crate) const CONTEXT_UNNAMED_COMPONENT: &str =
    "the GroupContext holds state for a component its app_components does not name (mls-extensions-11 §5)";

/// A refusal with the component it is about, for the hub's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Missing {
    pub(crate) why: &'static str,
    pub(crate) component: u16,
}

fn context_list(context: &GroupContext, list: u16) -> Option<&[u8]> {
    crate::room_tree::app_data(context, list)
}

fn leaf_list(leaf: &LeafNode, list: u16) -> Option<&[u8]> {
    leaf.extensions()
        .app_data_dictionary()
        .and_then(|extension| extension.dictionary().get(&list))
}

fn required(context: &GroupContext, list: u16) -> Vec<u16> {
    context_list(context, list)
        .and_then(decode_component_ids)
        .unwrap_or_default()
}

fn held(context: &GroupContext) -> Vec<u16> {
    context
        .extensions()
        .app_data_dictionary()
        .map(|extension| {
            extension
                .dictionary()
                .entries()
                .map(|entry| entry.id())
                .collect()
        })
        .unwrap_or_default()
}

/// The first of `requirements` (per list) that `leaf` does not list.
fn leaf_missing(leaf: &LeafNode, app_components: &[u16], safe_aad: &[u16]) -> Option<Missing> {
    let first = |list: u16, ids: &[u16], why: &'static str| {
        let required = mimi_core::app_components::encode_component_ids(ids);
        unsupported_components(Some(&required), leaf_list(leaf, list))
            .first()
            .map(|component| Missing {
                why,
                component: *component,
            })
    };
    first(APP_COMPONENTS, app_components, LEAF_MISSES_APP_COMPONENT)
        .or_else(|| first(SAFE_AAD, safe_aad, LEAF_MISSES_SAFE_AAD))
}

/// The first leaf `staged` adds or renews that misses one of `app_components` or `safe_aad`: each Add's KeyPackage
/// leaf, each Update's leaf, and the update path's leaf (an external joiner's among them).
fn new_leaf_missing(
    staged: &StagedCommit,
    app_components: &[u16],
    safe_aad: &[u16],
) -> Option<Missing> {
    staged
        .add_proposals()
        .find_map(|add| {
            leaf_missing(
                add.add_proposal().key_package().leaf_node(),
                app_components,
                safe_aad,
            )
        })
        .or_else(|| {
            staged.update_proposals().find_map(|update| {
                leaf_missing(
                    update.update_proposal().leaf_node(),
                    app_components,
                    safe_aad,
                )
            })
        })
        .or_else(|| {
            staged
                .update_path_leaf_node()
                .and_then(|leaf| leaf_missing(leaf, app_components, safe_aad))
        })
}

/// What a Commit newly requires, per list: in the resulting GroupContext's list and not in the one before.
pub(crate) struct NewlyRequired {
    pub(crate) app_components: Vec<u16>,
    pub(crate) safe_aad: Vec<u16>,
}

impl NewlyRequired {
    pub(crate) fn is_empty(&self) -> bool {
        self.app_components.is_empty() && self.safe_aad.is_empty()
    }
}

pub(crate) fn newly_required(before: &GroupContext, after: &GroupContext) -> NewlyRequired {
    let new = |list: u16| {
        let was = required(before, list);
        required(after, list)
            .into_iter()
            .filter(|id| !was.contains(id) && *id != APP_COMPONENTS && *id != SAFE_AAD)
            .collect()
    };
    NewlyRequired {
        app_components: new(APP_COMPONENTS),
        safe_aad: new(SAFE_AAD),
    }
}

/// A tracked Commit's checks that need only the Commit: its new leaves against the resulting GroupContext, and the
/// components the resulting GroupContext newly holds unnamed.
pub(crate) fn check_commit(before: &GroupContext, staged: &StagedCommit) -> Result<(), Missing> {
    let after = staged.group_context();
    let app_components = required(after, APP_COMPONENTS);
    let safe_aad = required(after, SAFE_AAD);
    if let Some(missing) = new_leaf_missing(staged, &app_components, &safe_aad) {
        return Err(missing);
    }
    let unnamed_before = unnamed_components(&held(before), context_list(before, APP_COMPONENTS));
    if let Some(component) = unnamed_components(&held(after), context_list(after, APP_COMPONENTS))
        .into_iter()
        .find(|id| !unnamed_before.contains(id))
    {
        return Err(Missing {
            why: CONTEXT_UNNAMED_COMPONENT,
            component,
        });
    }
    Ok(())
}

/// Every leaf of the resulting tree lists what the Commit newly requires.
pub(crate) fn check_members<'a>(
    newly: &NewlyRequired,
    leaves_after: impl Iterator<Item = &'a LeafNode>,
) -> Result<(), Missing> {
    leaves_after
        .filter_map(|leaf| leaf_missing(leaf, &newly.app_components, &newly.safe_aad))
        .next()
        .map_or(Ok(()), Err)
}

/// A seed's checks, in full: every leaf lists what the GroupContext requires, and the GroupContext names every
/// component it holds.
pub(crate) fn check_seed<'a>(
    context: &GroupContext,
    leaves: impl Iterator<Item = &'a LeafNode>,
) -> Result<(), Missing> {
    let app_components = required(context, APP_COMPONENTS);
    let safe_aad = required(context, SAFE_AAD);
    if let Some(missing) = leaves
        .filter_map(|leaf| leaf_missing(leaf, &app_components, &safe_aad))
        .next()
    {
        return Err(missing);
    }
    match unnamed_components(&held(context), context_list(context, APP_COMPONENTS)).first() {
        Some(component) => Err(Missing {
            why: CONTEXT_UNNAMED_COMPONENT,
            component: *component,
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
#[path = "leaf_components_tests.rs"]
mod tests;
