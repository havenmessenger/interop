//! The frank vector another implementation's receiver checks: `tests/vectors/franking/mimihubd_frank.json`, a frank this
//! hub makes with its own code, under fixed keys, for a message of known content, salt, sender, room and acceptance
//! time. The crypto repository carries the same file and verifies the frank with its receiver's check, so the two agree
//! on the franking tag, the server frank's context and the integrity signature. This test makes the vector again and
//! requires the checked-in file to be exactly it; with `MIMIHUBD_WRITE_FRANK_VECTOR=1` it writes the file first.

use std::fmt::Write as _;

use openmls::prelude::Ciphersuite;
use ring::hmac;

use super::*;

const VECTOR_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../tests/vectors/franking/mimihubd_frank.json"
);
const HUB: &str = "hub.example";
const HUB_KEY: [u8; 32] = [0x21; 32];
const SIGNING_SEED: [u8; 32] = [0x43; 32];
const SENDER: &str = "mimi://hub.example/u/alice";
const ROOM: &str = "mimi://hub.example/r/room";
const ACCEPTED: u64 = 1_700_000_000_000;
const SALT: [u8; 16] = [0x5a; 16];
const APPLICATION_DATA: &[u8] = b"an encoded MIMI content";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// The vector, as the checked-in file holds it.
fn vector() -> String {
    let keys = FrankingKeys::parse(
        &format!(
            "[[hub_key]]\nid = \"h\"\nsince = \"2020-01-01\"\nkey = \"{}\"\n[[signing_key]]\nid = \"a\"\nseed = \"{}\"\n",
            STANDARD.encode(HUB_KEY),
            STANDARD.encode(SIGNING_SEED)
        ),
        HUB,
    )
    .unwrap();
    let agent = keys.published_agent().to_vec();
    let room = keys
        .room_agent(
            &agent,
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        )
        .unwrap();
    // The sender's franking tag: HMAC-SHA256 under the content's salt over the whole application data (§5.4.1.1).
    let mut tag = [0u8; FRANKING_TAG_BYTES];
    tag.copy_from_slice(
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &SALT), APPLICATION_DATA).as_ref(),
    );
    let mut frank = Vec::new();
    keys.frank(room, &tag, SENDER, ROOM, ACCEPTED)
        .unwrap()
        .encode(&mut frank)
        .unwrap();
    let value = serde_json::json!({
        "generator": "github.com/havenmessenger/interop mimihubd/src/franking_vector_tests.rs, \
                      the_checked_in_frank_vector_is_what_this_hub_makes (MIMIHUBD_WRITE_FRANK_VECTOR=1 writes it)",
        "hub_domain": HUB,
        "hub_key": hex(&HUB_KEY),
        "signing_seed": hex(&SIGNING_SEED),
        "ciphersuite": 1,
        "agent": hex(&agent),
        "sender_uri": SENDER,
        "room_uri": ROOM,
        "accepted_timestamp": ACCEPTED,
        "salt": hex(&SALT),
        "application_data": hex(APPLICATION_DATA),
        "frank_aad": hex(&tag),
        "frank": hex(&frank),
    });
    format!("{}\n", serde_json::to_string_pretty(&value).unwrap())
}

/// The checked-in vector is the frank this hub makes for it, byte for byte. Revert check: change how the hub builds a
/// frank (its context, its HMAC input, its signature label) and the file no longer matches.
#[test]
fn the_checked_in_frank_vector_is_what_this_hub_makes() {
    let made = vector();
    if std::env::var_os("MIMIHUBD_WRITE_FRANK_VECTOR").is_some() {
        std::fs::create_dir_all(std::path::Path::new(VECTOR_PATH).parent().unwrap()).unwrap();
        std::fs::write(VECTOR_PATH, &made).unwrap();
    }
    let kept = std::fs::read_to_string(VECTOR_PATH).expect("the checked-in vector");
    assert_eq!(
        kept, made,
        "the checked-in frank vector is not what this hub makes"
    );
}
