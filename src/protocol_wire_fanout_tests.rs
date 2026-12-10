//! The FanoutMessage a hub builds for each `select` arm: the message, then that arm's tail, decoding back to itself.

use super::*;
use crate::test_helpers::{
    public_proposal_and_commit_with_standard_update, public_remove_proposal,
};

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

/// A Commit's tail is an empty `externalProposals`, an application message's an absent `frank`: one zero byte each.
#[test]
fn a_commit_and_an_application_message_end_in_one_zero_byte() {
    let (_, commit) = public_proposal_and_commit_with_standard_update();
    let commit = unhex(&commit);
    let fanout = FanoutMessage::commit(1_700_000_000_123, &commit);
    let bytes = fanout.encode().unwrap();
    assert_eq!(&bytes[..8], &1_700_000_000_123u64.to_be_bytes());
    assert_eq!(&bytes[8..], [&commit[..], &[0]].concat().as_slice());
    assert_eq!(FanoutMessage::decode(&bytes).unwrap(), fanout);

    let application = FanoutMessage::application(7, b"opaque");
    assert_eq!(application.message_and_tail, b"opaque\0");
}

/// A proposal's tail is its bundle's `moreProposals`: one length prefix over the concatenated MLSMessages.
#[test]
fn a_proposal_carries_more_proposals_under_one_length() {
    let (proposal, _) = public_proposal_and_commit_with_standard_update();
    let proposal = unhex(&proposal);
    let more = unhex(&public_remove_proposal());
    let fanout = FanoutMessage::proposal(9, &proposal, std::slice::from_ref(&more)).unwrap();
    let tail = &fanout.message_and_tail[proposal.len()..];
    let mut expected = Vec::new();
    VLBytes::new(more.clone())
        .tls_serialize(&mut expected)
        .unwrap();
    assert_eq!(tail, expected.as_slice());
    let encoded = fanout.encode().unwrap();
    assert_eq!(FanoutMessage::decode(&encoded).unwrap(), fanout);

    let alone = FanoutMessage::proposal(9, &proposal, &[]).unwrap();
    assert_eq!(&alone.message_and_tail[proposal.len()..], &[0]);
}

/// A Welcome is wrapped as an `mls_welcome` MLSMessage and followed by the ratchet tree option as given.
#[test]
fn a_welcome_is_wrapped_and_followed_by_its_tree_option() {
    let fanout = FanoutMessage::welcome(3, b"WELCOME", b"\x01TREE");
    assert_eq!(fanout.message_and_tail, b"\x00\x01\x00\x03WELCOME\x01TREE");
}

/// A Commit, a proposal with its `moreProposals`, and a Welcome with a full tree, each as a hub builds it.
fn three_fanouts() -> Vec<FanoutMessage> {
    let added = crate::test_fixtures::add_commit();
    let (proposal, _) = public_proposal_and_commit_with_standard_update();
    let more = unhex(&public_remove_proposal());
    let tree = [&[1u8][..], &[3], b"abc"].concat();
    vec![
        FanoutMessage::commit(1, &added.commit),
        FanoutMessage::proposal(2, &unhex(&proposal), &[more]).unwrap(),
        FanoutMessage::welcome(3, &added.welcome, &tree),
    ]
}

fn concatenated(fanouts: &[FanoutMessage]) -> Vec<u8> {
    fanouts
        .iter()
        .flat_map(|fanout| fanout.encode().unwrap())
        .collect()
}

/// Several FanoutMessages concatenated in one body (§5.5) are each read, in order, each with exactly its own tail.
/// Revert check: keep everything after the first message as its tail, and the batch reads as one.
#[test]
fn concatenated_fanout_messages_are_read_in_order() {
    let fanouts = three_fanouts();
    assert_eq!(
        FanoutMessage::decode_batch(&concatenated(&fanouts)).unwrap(),
        fanouts,
        "PLANT-FANOUT-BATCH"
    );
    // One message alone is a batch of one, and `decode` reads it.
    let one = fanouts[0].encode().unwrap();
    assert_eq!(
        FanoutMessage::decode_batch(&one).unwrap(),
        vec![fanouts[0].clone()]
    );
    assert_eq!(FanoutMessage::decode(&one).unwrap(), fanouts[0]);
}

/// Bytes after a message that are not another whole FanoutMessage refuse the body, so a caller delivers none of it; a
/// single message followed by anything is refused by `decode` too, never kept as its tail. Revert check: stop at the
/// first message, and the garbage is accepted.
#[test]
fn bytes_after_a_message_that_are_not_one_refuse_the_body() {
    let fanouts = three_fanouts();
    let mut body = fanouts[0].encode().unwrap();
    body.extend_from_slice(b"\x00\x00\x00\x00\x00\x00\x00\x09garbage");
    assert!(
        FanoutMessage::decode_batch(&body).is_err(),
        "PLANT-FANOUT-TRAILING: garbage after the first message was accepted"
    );
    assert!(matches!(
        FanoutMessage::decode(&body),
        Err(WireError::Trailing { .. })
            | Err(WireError::MlsMessage(_))
            | Err(WireError::Codec { .. })
    ));
    // A truncated last message refuses the whole body as well.
    let whole = concatenated(&fanouts);
    assert!(FanoutMessage::decode_batch(&whole[..whole.len() - 1]).is_err());
    assert!(FanoutMessage::decode_batch(&[]).is_err());
}

/// A Welcome's `RatchetTreeOption` ends where its representation says: a `<V>` tree or URL, or nothing. An unknown
/// representation refuses the message.
#[test]
fn each_ratchet_tree_representation_has_its_own_length() {
    let added = crate::test_fixtures::add_commit();
    let commit = FanoutMessage::commit(9, &added.commit);
    for option in [
        [&[1u8][..], &[2], b"ab"].concat(),
        [&[2u8][..], &[5], b"https"].concat(),
        vec![3],
        vec![4],
    ] {
        let welcome = FanoutMessage::welcome(8, &added.welcome, &option);
        let read =
            FanoutMessage::decode_batch(&concatenated(&[welcome.clone(), commit.clone()])).unwrap();
        assert_eq!(read, vec![welcome, commit.clone()], "option {option:?}");
    }
    let unknown = FanoutMessage::welcome(8, &added.welcome, &[9]);
    assert!(FanoutMessage::decode(&unknown.encode().unwrap()).is_err());
}

/// An application message's `optional Frank`: absent is the tag alone; present is the tag, `server_frank[32]`, a
/// `CipherSuite` and the signature `<V>`; one cut short is refused.
#[test]
fn an_optional_frank_is_sized_by_its_fields() {
    assert_eq!(optional_frank_len(&[0, 0xAA]).unwrap(), 1);
    let frank = [&[1u8][..], &[0x11; 32], &[0x00, 0x01], &[3], b"sig"].concat();
    assert_eq!(
        optional_frank_len(&[&frank[..], b"next"].concat()).unwrap(),
        frank.len()
    );
    assert!(optional_frank_len(&frank[..frank.len() - 1]).is_err());
    assert!(optional_frank_len(&[2]).is_err());
    assert!(optional_frank_len(&[]).is_err());
}

fn franked(timestamp: u64, message: &[u8], frank: &[u8]) -> FanoutMessage {
    FanoutMessage {
        protocol: PROTOCOL_MLS10,
        timestamp,
        message_and_tail: [message, &[1], frank].concat(),
    }
}

/// An application message's parts are its MLSMessage and the encoded Frank as sent, with no presence
/// tag; one without a frank has none. Revert check: return the tag with the frank, or drop the frank, and this fails.
#[test]
fn an_application_message_splits_into_its_message_and_frank_bytes() {
    let message = crate::test_fixtures::application_message(b"hello");
    let frank = [&[0x5A; 32][..], &[0x00, 0x01], &[4], b"sig!"].concat();
    let fanout = franked(7, &message, &frank);
    let read = FanoutMessage::decode(&fanout.encode().unwrap()).unwrap();
    assert_eq!(
        read.application_parts().unwrap(),
        Some(ApplicationParts {
            message: &message,
            frank: Some(&frank)
        }),
        "PLANT-FRANK-SPLIT"
    );
    let plain = FanoutMessage::application(7, &message);
    assert_eq!(
        plain.application_parts().unwrap(),
        Some(ApplicationParts {
            message: &message,
            frank: None
        })
    );
}

/// A Commit, a proposal or a Welcome has no application parts.
#[test]
fn only_an_application_message_has_application_parts() {
    for fanout in three_fanouts() {
        assert_eq!(fanout.application_parts().unwrap(), None, "{fanout:?}");
    }
}

/// A frank tag that is neither 0 nor 1, a frank cut short, or bytes after the frank are refused.
#[test]
fn a_malformed_frank_tail_has_no_parts() {
    let message = crate::test_fixtures::application_message(b"hello");
    let frank = [&[0x5A; 32][..], &[0x00, 0x01], &[4], b"sig!"].concat();
    let bad_tag = FanoutMessage {
        protocol: PROTOCOL_MLS10,
        timestamp: 7,
        message_and_tail: [&message[..], &[2]].concat(),
    };
    let cut = franked(7, &message, &frank[..frank.len() - 1]);
    let more = franked(7, &message, &[&frank[..], b"x"].concat());
    for fanout in [bad_tag, cut, more] {
        assert!(fanout.application_parts().is_err(), "{fanout:?}");
        assert!(FanoutMessage::decode(&fanout.encode().unwrap()).is_err());
    }
}
