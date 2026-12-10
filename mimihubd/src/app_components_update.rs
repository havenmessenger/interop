//! A tracked Commit that changes the room's `app_components` (draft-ietf-mls-extensions-11 §5.1: "The app_components,
//! safe_aad, and content_media_types entries in the GroupContext are updated with AppDataUpdate proposals"). Its value
//! is resolved whole by the shared resolver (`mimi_core::app_data::resolve_component`); here it is held to what the
//! new value means:
//! - a component it adds is listed by every member of the resulting tree (§5: "A Commit is invalid if the GroupContext
//!   of the resulting epoch requires a component that a member of the resulting epoch does not list");
//! - a component it drops leaves no state behind (§5: "A GroupContext is invalid if its app_data_dictionary extension
//!   contains an entry for a component other than app_components and safe_aad that is not listed in app_components").
//!
//! Who may make the change is decided with the room's other policy changes (`lib.rs`, `authorize_tracked_commit`): an
//! addition that sets the added component's state in the same Commit is authorized by that state's own rule, and a bare
//! addition needs `canChangeRoomMembershipStyle`.

use mimi_core::app_components::{
    decode_component_ids, unsupported_components, APP_COMPONENTS, SAFE_AAD,
};
use openmls::group::GroupContext;
use openmls::prelude::LeafNode;

pub(crate) const MEMBER_MISSES_ADDED: &str =
    "the Commit makes the room require a component a member's leaf does not list (mls-extensions-11 §5)";
pub(crate) const DROPPED_KEEPS_STATE: &str =
    "the Commit drops a component from app_components and leaves its state in the room (mls-extensions-11 §5)";

fn named(context: &GroupContext) -> Vec<u16> {
    crate::room_tree::app_data(context, APP_COMPONENTS)
        .and_then(decode_component_ids)
        .unwrap_or_default()
}

/// What a Commit changes in `app_components`: the ids the resulting list names that the one before didn't, and the
/// reverse. `None` when the entry is unchanged.
pub(crate) struct Change {
    pub(crate) added: Vec<u16>,
    pub(crate) dropped: Vec<u16>,
}

pub(crate) fn change(before: &GroupContext, after: &GroupContext) -> Option<Change> {
    if crate::room_tree::app_data(before, APP_COMPONENTS)
        == crate::room_tree::app_data(after, APP_COMPONENTS)
    {
        return None;
    }
    let (was, now) = (named(before), named(after));
    let outside = |id: &u16| *id != APP_COMPONENTS && *id != SAFE_AAD;
    Some(Change {
        added: now
            .iter()
            .copied()
            .filter(|id| outside(id) && !was.contains(id))
            .collect(),
        dropped: was
            .iter()
            .copied()
            .filter(|id| outside(id) && !now.contains(id))
            .collect(),
    })
}

/// Whether `change` is a bare list change in part: a component it adds whose state the Commit does not set (absent
/// after it, or unchanged from before), or a component it drops that held no state before it. Such a change needs
/// `canChangeRoomMembershipStyle`; one that comes with its state is authorized by that state's own rule.
pub(crate) fn is_bare(change: &Change, before: &GroupContext, after: &GroupContext) -> bool {
    change.added.iter().any(|id| {
        let now = crate::room_tree::app_data(after, *id);
        now.is_none() || now == crate::room_tree::app_data(before, *id)
    }) || change
        .dropped
        .iter()
        .any(|id| crate::room_tree::app_data(before, *id).is_none())
}

/// Hold `change` to the resulting GroupContext and the leaves of the resulting tree: the component, with the reason.
pub(crate) fn check<'a>(
    change: &Change,
    after: &GroupContext,
    leaves_after: impl Iterator<Item = &'a LeafNode>,
) -> Result<(), (&'static str, u16)> {
    if let Some(id) = change
        .dropped
        .iter()
        .find(|id| crate::room_tree::app_data(after, **id).is_some())
    {
        return Err((DROPPED_KEEPS_STATE, *id));
    }
    if change.added.is_empty() {
        return Ok(());
    }
    let required = mimi_core::app_components::encode_component_ids(&change.added);
    for leaf in leaves_after {
        let listed = leaf
            .extensions()
            .app_data_dictionary()
            .and_then(|extension| extension.dictionary().get(&APP_COMPONENTS));
        if let Some(id) = unsupported_components(Some(&required), listed).first() {
            return Err((MEMBER_MISSES_ADDED, *id));
        }
    }
    Ok(())
}
