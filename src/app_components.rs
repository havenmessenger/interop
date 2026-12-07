//! The `app_components` component (draft-ietf-mls-extensions §5): in a GroupContext, the components every member must
//! support; in a LeafNode, the components that member supports.
//!
//! A GroupContext is invalid if its app data dictionary holds an entry for a component other than `app_components` and
//! `safe_aad` that its `app_components` does not list, and a LeafNode in a group is invalid if it does not list every
//! component the GroupContext's `app_components` lists. `app_components` and `safe_aad` are never listed themselves.
//! These are the checks a strict client makes on a Welcome; [`unnamed_components`] and [`unsupported_components`] make
//! them the same way.

/// `app_components`' component id.
pub const APP_COMPONENTS: u16 = 0x0001;
/// `safe_aad`'s component id.
pub const SAFE_AAD: u16 = 0x0002;

/// An `app_components` value naming `ids`: `ComponentID component_ids<V>`, each id two bytes behind an RFC 9420 §2.1.2
/// length, in ascending order without repeats.
pub fn encode_component_ids(ids: &[u16]) -> Vec<u8> {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let body: Vec<u8> = ids.iter().flat_map(|id| id.to_be_bytes()).collect();
    let mut out = Vec::with_capacity(body.len() + 4);
    // ComponentIDs are few: a list of up to 8191 fits the two-byte length form.
    match body.len() {
        len if len < 64 => out.push(u8::try_from(len).unwrap_or(0)),
        len => {
            let len = u16::try_from(len.min(0x3fff)).unwrap_or(0x3fff);
            out.extend_from_slice(&(0x4000 | len).to_be_bytes());
        }
    }
    out.extend_from_slice(&body);
    out
}

/// The component ids an `app_components` value names, or `None` when it does not read as one.
pub fn decode_component_ids(value: &[u8]) -> Option<Vec<u16>> {
    let (&first, rest) = value.split_first()?;
    let (length, rest) = match first >> 6 {
        0 => (usize::from(first), rest),
        1 => {
            let (&second, rest) = rest.split_first()?;
            (usize::from(first & 0x3f) << 8 | usize::from(second), rest)
        }
        2 => {
            let (bytes, rest) = rest.split_at_checked(3)?;
            let mut length = usize::from(first & 0x3f);
            for &byte in bytes {
                length = length << 8 | usize::from(byte);
            }
            (length, rest)
        }
        _ => return None,
    };
    if rest.len() != length || length % 2 != 0 {
        return None;
    }
    Some(
        rest.chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect(),
    )
}

/// The components a GroupContext holds state for and its `app_components` does not list (mls-extensions §5): empty for
/// a valid GroupContext. `dictionary` is the ids of its app data dictionary's entries; `app_components` the value of
/// its `app_components` entry, if it has one. A value that does not read lists nothing.
pub fn unnamed_components(dictionary: &[u16], app_components: Option<&[u8]>) -> Vec<u16> {
    let named = app_components
        .and_then(decode_component_ids)
        .unwrap_or_default();
    dictionary
        .iter()
        .copied()
        .filter(|id| *id != APP_COMPONENTS && *id != SAFE_AAD && !named.contains(id))
        .collect()
}

/// The components a GroupContext requires (its `app_components` value) that a LeafNode's `app_components` value does
/// not list: empty for a leaf the group may hold. A leaf with no `app_components` lists nothing.
pub fn unsupported_components(required: Option<&[u8]>, leaf: Option<&[u8]>) -> Vec<u16> {
    let listed = leaf.and_then(decode_component_ids).unwrap_or_default();
    required
        .and_then(decode_component_ids)
        .unwrap_or_default()
        .into_iter()
        .filter(|id| *id != APP_COMPONENTS && *id != SAFE_AAD && !listed.contains(id))
        .collect()
}

#[cfg(test)]
#[path = "app_components_tests.rs"]
mod tests;
