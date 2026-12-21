use super::*;

/// A provider is named once per proof: its next request adds no line, and a renewed certificate or a signature does.
/// Revert check: log every accepted request, and the second one has a line.
#[test]
fn a_provider_is_named_once_for_each_proof() {
    let seen = PeersSeen::default();
    assert_eq!(
        seen.first("peer.example", "certificate sha256=aa")
            .as_deref(),
        Some("[mimihubd] provider auth accepted peer.example by certificate sha256=aa")
    );
    assert_eq!(
        seen.first("Peer.Example", "certificate sha256=aa"),
        None,
        "PLANT-PEER-SEEN-ONCE"
    );
    assert!(seen
        .first("peer.example", "certificate sha256=bb")
        .is_some());
    assert!(seen
        .first("peer.example", "signature, key a1._mimi.peer.example")
        .is_some());
}

/// What is remembered is bounded.
#[test]
fn what_is_remembered_is_bounded() {
    let seen = PeersSeen::default();
    for n in 0..MAX_SEEN {
        assert!(seen.first("peer.example", &n.to_string()).is_some());
    }
    assert!(seen.first("peer.example", "one more").is_none());
}
