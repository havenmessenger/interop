//! A FanoutMessage whose Commit carries AppDataUpdates, the way a protocol-07 room changes its participant list and
//! policy, is read as one. The Commits are those of the protocol-07 vectors.

use mimi_core::protocol_wire::{FanoutMessage, HandshakeBundle};
use serde::Deserialize;

/// The gates asked to accept 0x0001 only.
const ONLY_AES: &[u16] = &[mimi_core::gate::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519];

const VECTORS_JSON: &str = include_str!("vectors/protocol07-vectors.json");

#[derive(Deserialize)]
struct Vectors {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    hex: String,
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_commit_with_app_data_updates_is_read_as_a_fanout_message_and_kept_as_sent() {
    let vectors: Vectors = serde_json::from_str(VECTORS_JSON).unwrap();
    let mut read = 0;
    let mut batch = Vec::new();
    let mut each = Vec::new();
    for id in [
        "up-01-participant-list-private-type",
        "up-02-participant-list-app-data-update",
        "up-04-added-participants-are-appended",
        "up-05-roles-list-app-data-update",
    ] {
        let vector = vectors.vectors.iter().find(|v| v.id == id).unwrap();
        let HandshakeBundle::Commit {
            proposal_or_commit, ..
        } = HandshakeBundle::decode(&bytes(&vector.hex), ONLY_AES).unwrap()
        else {
            panic!("{id} is not a Commit bundle");
        };
        // The Commit, then its tail: an empty `externalProposals`.
        let message_and_tail = [proposal_or_commit.clone(), vec![0]].concat();
        let body = [
            1_700_000_000_000u64.to_be_bytes().to_vec(),
            message_and_tail.clone(),
        ]
        .concat();
        let fanout = FanoutMessage::decode(&body).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(fanout.message_and_tail, message_and_tail, "{id}");
        batch.extend_from_slice(&body);
        each.push(fanout);
        read += 1;
    }
    assert_eq!(read, 4);
    // Read back to back, each Commit ends where its own bytes end, though openmls reads a rewritten copy of the ones
    // carrying AppDataUpdates: one length taken from the copy would misplace every message after it.
    assert_eq!(FanoutMessage::decode_batch(&batch).unwrap(), each);
}
