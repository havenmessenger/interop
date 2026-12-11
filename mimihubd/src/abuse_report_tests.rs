use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use mimi_core::content::{
    sorted_extensions, to_content08_cbor, Disposition, MimiContent, NestedPart, PartBody,
};
use mimi_core::franking::FrankingAgentData;
use mimi_core::protocol_wire::{AbuseReport, AbusiveMessage, IdentifierUri, ABUSE_TYPE_RESERVED};
use openmls::prelude::tls_codec::VLBytes;
use openmls::prelude::{BasicCredential, Ciphersuite};
use tower::ServiceExt as _;

use super::*;
use crate::Provider;

const DOMAIN: &str = "hub.example";
const ROOM: &str = "mimi://hub.example/r/room";
const MALLORY: &str = "mimi://b.example/u/mallory";
const ALICE: &str = "mimi://a.example/u/alice";
const SEED: [u8; 32] = [0x33; 32];
const SALT: [u8; 16] = [0x5c; 16];
/// 2027-01-02, after the hub key took effect.
const AT: u64 = 1_798_848_000_000;

fn key_file(hub_key: [u8; 32]) -> String {
    format!(
        "[[hub_key]]\nid = \"k\"\nsince = \"2026-12-01\"\nkey = \"{}\"\n\n\
         [[signing_key]]\nid = \"a\"\nseed = \"{}\"\n",
        STANDARD.encode(hub_key),
        STANDARD.encode(SEED)
    )
}

fn keys() -> FrankingKeys {
    FrankingKeys::parse(&key_file([0x22; 32]), DOMAIN).unwrap()
}

/// A hub with the same signing key and another hub key: its franks verify, and never as this hub's.
fn other_hub_keys() -> FrankingKeys {
    FrankingKeys::parse(&key_file([0x99; 32]), DOMAIN).unwrap()
}

/// A CBOR text string of fewer than 256 bytes.
fn cbor_text(text: &str) -> Vec<u8> {
    let len = text.len();
    let mut out = if len < 24 {
        vec![0x60 + u8::try_from(len).unwrap()]
    } else {
        vec![0x78, u8::try_from(len).unwrap()]
    };
    out.extend_from_slice(text.as_bytes());
    out
}

/// Encoded MIMI content naming `sender` and `room` when given.
fn content(sender: Option<&str>, room: Option<&str>, text: &str) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(sender) = sender {
        extensions.push((vec![0x01], cbor_text(sender)));
    }
    if let Some(room) = room {
        extensions.push((vec![0x02], cbor_text(room)));
    }
    to_content08_cbor(&MimiContent {
        salt: SALT,
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: sorted_extensions(extensions),
        nested_part: NestedPart {
            disposition: Disposition::Render,
            language: String::new(),
            body: PartBody::Single {
                content_type: "text/plain".into(),
                content: text.as_bytes().to_vec(),
            },
        },
    })
    .unwrap()
}

/// The message as `hub` franked it when it accepted `message_content` from `sender` in `room` at `at`.
fn franked(
    hub: &FrankingKeys,
    message_content: Vec<u8>,
    sender: &str,
    room: &str,
    at: u64,
) -> AbusiveMessage {
    let agent_value = FrankingAgentData {
        franking_signature_key: VLBytes::new(
            ring::signature::KeyPair::public_key(
                &ring::signature::Ed25519KeyPair::from_seed_unchecked(&SEED).unwrap(),
            )
            .as_ref()
            .to_vec(),
        ),
        credential: BasicCredential::new(DOMAIN.as_bytes().to_vec()).into(),
    }
    .encode()
    .unwrap();
    let agent = hub
        .room_agent(
            &agent_value,
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        )
        .unwrap();
    let tag = franking_tag(&SALT, &message_content);
    AbusiveMessage {
        frank: hub.frank(agent, &tag, sender, room, at).unwrap(),
        message_content,
        accepted_timestamp: at,
    }
}

/// Mallory's message in the room, as this hub franked it.
fn genuine() -> AbusiveMessage {
    franked(
        &keys(),
        content(Some(MALLORY), Some(ROOM), "abuse"),
        MALLORY,
        ROOM,
        AT,
    )
}

fn report(messages: Vec<AbusiveMessage>) -> AbuseReport {
    AbuseReport {
        reporting_user: IdentifierUri(ALICE.into()),
        alleged_abuser_uri: IdentifierUri(MALLORY.into()),
        reason_code: ABUSE_TYPE_RESERVED,
        note: "abuse".into(),
        messages,
    }
}

/// Alice's provider, which sends her reports.
fn alices_provider() -> Option<&'static crate::peer::PeerIdentity> {
    static PEER: std::sync::OnceLock<crate::peer::PeerIdentity> = std::sync::OnceLock::new();
    Some(PEER.get_or_init(|| crate::peer::PeerIdentity::signed("a.example")))
}

fn hub() -> Provider {
    Provider::in_memory(DOMAIN)
        .unwrap()
        .with_franking(Arc::new(keys()))
}

/// The check a report fails at the hub, in a room it franks, with nothing stored, or `None` when it is recorded with
/// every message verified.
fn refusal(hub: &Provider, report: &AbuseReport) -> Option<Unverified> {
    match hub.record_report_abuse(ROOM, report, true, 1) {
        Ok(()) => {
            let attached = i64::try_from(report.messages.len()).unwrap();
            let expected = if hub.franking.is_some() {
                (attached, 0)
            } else {
                (0, attached)
            };
            assert_eq!(
                hub.abuse_report_message_counts(ROOM).unwrap(),
                vec![expected]
            );
            None
        }
        Err(e) => {
            assert_eq!(
                hub.abuse_report_count(ROOM).unwrap(),
                0,
                "a refused report is not stored"
            );
            Some(
                *e.downcast_ref::<Unverified>()
                    .expect("an Unverified refusal"),
            )
        }
    }
}

#[test]
fn a_message_this_hub_franked_is_accepted_with_its_report() {
    assert_eq!(refusal(&hub(), &report(vec![genuine(), genuine()])), None);
}

#[test]
fn a_report_without_messages_needs_no_keys() {
    let plain = Provider::in_memory(DOMAIN).unwrap();
    assert_eq!(refusal(&plain, &report(Vec::new())), None);
}

#[test]
fn the_uris_compare_in_canonical_form() {
    let message = franked(
        &keys(),
        content(
            Some("MIMI://B.EXAMPLE/u/mallory"),
            Some("mimi://HUB.example/r/room"),
            "abuse",
        ),
        MALLORY,
        ROOM,
        AT,
    );
    assert_eq!(refusal(&hub(), &report(vec![message])), None);
}

#[test]
fn a_hub_without_keys_counts_every_message_unverified() {
    let plain = Provider::in_memory(DOMAIN).unwrap();
    let mut forged = genuine();
    forged.frank.server_frank[0] ^= 1;
    assert_eq!(refusal(&plain, &report(vec![genuine(), forged])), None);
    assert_eq!(
        plain.abuse_report_message_counts(ROOM).unwrap(),
        vec![(0, 2)]
    );
}

#[test]
fn a_room_this_hub_does_not_frank_takes_messages_unverified() {
    // The room is not one the hub keeps a tree for, so it names no agent of this hub's: nothing it carried was franked
    // here, and the report is taken with its messages counted as the reporter's word.
    let hub = hub();
    let mut forged = genuine();
    forged.frank.server_frank[0] ^= 1;
    hub.process_report_abuse(ROOM, &report(vec![forged, genuine()]), alices_provider(), 1)
        .unwrap();
    assert_eq!(hub.abuse_report_message_counts(ROOM).unwrap(), vec![(0, 2)]);
}

#[test]
fn changed_content_is_refused() {
    let mut message = genuine();
    message.message_content = content(Some(MALLORY), Some(ROOM), "harmless");
    assert_eq!(
        refusal(&hub(), &report(vec![message])),
        Some(Unverified::Frank)
    );
}

#[test]
fn another_acceptance_time_is_refused() {
    let mut message = genuine();
    message.accepted_timestamp += 1;
    assert_eq!(
        refusal(&hub(), &report(vec![message])),
        Some(Unverified::Frank)
    );
}

#[test]
fn a_frank_of_another_hub_key_is_refused() {
    let message = franked(
        &other_hub_keys(),
        content(Some(MALLORY), Some(ROOM), "abuse"),
        MALLORY,
        ROOM,
        AT,
    );
    assert_eq!(
        refusal(&hub(), &report(vec![message])),
        Some(Unverified::Frank)
    );
}

#[test]
fn a_frank_signed_over_another_context_is_refused() {
    // The hub's own frank for the same content, made for another sender: the HMAC and the signature both bind it.
    let message = franked(
        &keys(),
        content(Some(MALLORY), Some(ROOM), "abuse"),
        ALICE,
        ROOM,
        AT,
    );
    assert_eq!(
        refusal(&hub(), &report(vec![message])),
        Some(Unverified::Frank)
    );
}

#[test]
fn a_message_from_another_room_is_refused() {
    let other = "mimi://hub.example/r/other";
    let message = franked(
        &keys(),
        content(Some(MALLORY), Some(other), "abuse"),
        MALLORY,
        other,
        AT,
    );
    assert_eq!(
        refusal(&hub(), &report(vec![message])),
        Some(Unverified::OtherRoom)
    );
}

#[test]
fn a_message_from_someone_other_than_the_alleged_abuser_is_refused() {
    let message = franked(
        &keys(),
        content(Some(ALICE), Some(ROOM), "hello"),
        ALICE,
        ROOM,
        AT,
    );
    assert_eq!(
        refusal(&hub(), &report(vec![genuine(), message])),
        Some(Unverified::OtherSender)
    );
}

#[test]
fn content_naming_no_sender_or_no_room_is_refused() {
    for (sender, room) in [(None, Some(ROOM)), (Some(MALLORY), None)] {
        let message = franked(&keys(), content(sender, room, "abuse"), MALLORY, ROOM, AT);
        assert_eq!(
            refusal(&hub(), &report(vec![message])),
            Some(Unverified::NoUri)
        );
    }
}

#[test]
fn content_this_hub_does_not_read_is_refused() {
    // MIMI content behind a media type, as an ApplicationFraming would carry it.
    let mut framed = vec![10];
    framed.extend_from_slice(b"text/plain");
    framed.extend(content(Some(MALLORY), Some(ROOM), "abuse"));
    let message = franked(&keys(), framed, MALLORY, ROOM, AT);
    assert_eq!(
        refusal(&hub(), &report(vec![message])),
        Some(Unverified::Content)
    );
}

#[test]
fn the_franking_tag_is_the_hmac_of_the_message_under_its_salt() {
    let tag = franking_tag(&SALT, b"message");
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &SALT);
    assert!(ring::hmac::verify(&key, b"message", &tag).is_ok());
}

async fn post(hub: Provider, report: &AbuseReport) -> (StatusCode, String) {
    let router = crate::http::build_router(Arc::new(Mutex::new(hub)));
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mimi/pl/reportAbuse/mimi%3A%2F%2Fhub.example%2Fr%2Froom")
                .extension(crate::peer::PeerCert(alices_provider().cloned()))
                .body(Body::from(report.encode().unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// A hub keeping `ROOM`'s tree, seeded from Mallory's group, whose GroupContext names this hub's franking agent.
fn franking_room() -> Provider {
    use mimi_core::app_components::{encode_component_ids, APP_COMPONENTS, SAFE_AAD};
    use mimi_core::franking::{FRANKING_AGENT, FRANK_AAD};
    use mimi_core::protocol_wire::{GroupInfoOption, GroupInfoRepresentation};
    use openmls::prelude::tls_codec::Serialize as _;

    let hub = hub();
    hub.add_participant(ROOM, MALLORY, 1).unwrap();
    let mallory = crate::mls_fixtures::Member::new(MALLORY);
    let components = vec![
        (
            APP_COMPONENTS,
            encode_component_ids(&[FRANK_AAD, FRANKING_AGENT]),
        ),
        (SAFE_AAD, encode_component_ids(&[FRANK_AAD])),
        (FRANKING_AGENT, keys().published_agent().to_vec()),
    ];
    let mut group = mallory.create_group_listing(
        b"mimi://b.example/g/room",
        &components,
        Some(&[FRANK_AAD, FRANKING_AGENT]),
    );
    group
        .self_update(&mallory.provider, &mallory.signer, Default::default())
        .unwrap();
    group.merge_pending_commit(&mallory.provider).unwrap();
    let tree = group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    hub.seed_room_tree(
        ROOM,
        0,
        Some(&crate::peer::PeerIdentity::signed("b.example")),
        &GroupInfoOption {
            representation: GroupInfoRepresentation::Full,
            payload: crate::mls_fixtures::group_info_after(&group, &mallory),
        },
        &[&[1u8][..], &tree].concat(),
    );
    assert!(
        hub.room_franking(ROOM).unwrap().is_some(),
        "the room franks here"
    );
    hub
}

#[test]
fn a_room_this_hub_franks_validates_each_message() {
    let hub = franking_room();
    let mut forged = genuine();
    forged.frank.server_frank[0] ^= 1;
    let err = hub
        .process_report_abuse(ROOM, &report(vec![genuine(), forged]), alices_provider(), 1)
        .expect_err("a forged frank in a room this hub franks");
    assert_eq!(err.downcast_ref::<Unverified>(), Some(&Unverified::Frank));
    assert_eq!(hub.abuse_report_count(ROOM).unwrap(), 0);
    hub.process_report_abuse(ROOM, &report(vec![genuine()]), alices_provider(), 1)
        .unwrap();
    assert_eq!(hub.abuse_report_message_counts(ROOM).unwrap(), vec![(1, 0)]);
}

#[tokio::test]
async fn the_wire_route_answers_201_or_422_by_the_room_and_the_frank() {
    let mut forged = genuine();
    forged.frank.server_frank[0] ^= 1;
    let (status, _) = post(franking_room(), &report(vec![genuine()])).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = post(franking_room(), &report(vec![forged.clone()])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("abusive-message-unverified"), "{body}");
    let (status, _) = post(hub(), &report(vec![forged])).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a room this hub does not frank"
    );
}

#[test]
fn the_store_keeps_none_of_an_attached_messages_content() {
    const SECRET: &str = "attached-plaintext-7f3a";
    const NOTE: &str = "stored-note-4c21";
    let dir = std::env::temp_dir().join(format!("mimihubd-abuse-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hub.db");
    {
        let hub = Provider::open(DOMAIN, path.to_str().unwrap())
            .unwrap()
            .with_franking(Arc::new(keys()));
        let message = franked(
            &keys(),
            content(Some(MALLORY), Some(ROOM), SECRET),
            MALLORY,
            ROOM,
            AT,
        );
        let mut accepted = report(vec![message]);
        accepted.note = NOTE.into();
        hub.process_report_abuse(ROOM, &accepted, alices_provider(), 1)
            .unwrap();
        assert_eq!(hub.abuse_report_count(ROOM).unwrap(), 1);
    }
    // Every file the store wrote (the database, and its write-ahead log and index when present).
    let mut stored = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        stored.extend(std::fs::read(entry.unwrap().path()).unwrap());
    }
    let holds = |needle: &str| stored.windows(needle.len()).any(|w| w == needle.as_bytes());
    assert!(holds(NOTE), "the scan reads what the store wrote");
    assert!(
        !holds(SECRET),
        "an attached message's content reached the store"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The source of the function `signature` opens in `file`, to its closing brace at `end`.
fn body<'a>(file: &'a str, signature: &str, end: &str) -> &'a str {
    let start = file.find(signature).expect(signature);
    let len = file[start..].find(end).expect(end);
    &file[start..start + len]
}

#[test]
fn the_report_path_writes_no_log_line() {
    // The hub logs to standard error; nothing on the path a report takes may write there, so attached content can
    // never reach a log.
    const WRITERS: [&str; 6] = [
        "eprintln!",
        "println!",
        "eprint!",
        "dbg!",
        "tracing::",
        "log::",
    ];
    let module = include_str!("abuse_report.rs");
    let lib = include_str!("lib.rs");
    let http = include_str!("http.rs");
    let franking = include_str!("franking.rs");
    let path = [
        module,
        body(lib, "pub fn process_report_abuse(", "\n    }\n"),
        body(lib, "pub(crate) fn record_report_abuse(", "\n    }\n"),
        body(http, "async fn report_abuse_wire(", "\n}\n"),
        body(franking, "pub fn validates(", "\n    }\n"),
    ];
    for source in path {
        assert!(source.len() > 200, "the guard reads a whole function");
        for writer in WRITERS {
            assert!(
                !source.contains(writer),
                "{writer} on the report path:\n{source}"
            );
        }
    }
}

#[tokio::test]
async fn who_may_report_is_settled_before_any_frank_is_read() {
    // A room this hub franks, under a policy that gives Alice no role: her report with a forged frank is refused as hers
    // to make, 403, never 422, so a reporter who may not report learns nothing of the franks.
    let room_policy = || mimi_core::room_policy::RoomPolicy {
        base: mimi_core::room_policy::BaseRoomPolicy::default(),
        roles: vec![mimi_core::room_policy::Role {
            role_index: 1,
            role_name: "banned".into(),
            capabilities: Vec::new(),
            authorized_role_changes: Vec::new(),
            maximum_participants: None,
            maximum_active_participants: None,
        }],
    };
    let mut forged = genuine();
    forged.frank.server_frank[0] ^= 1;
    let hub = franking_room();
    hub.set_room_policy(ROOM, &room_policy(), 1).unwrap();
    let err = hub
        .process_report_abuse(ROOM, &report(vec![forged.clone()]), alices_provider(), 1)
        .expect_err("Alice may not report here");
    assert!(err.is::<super::ReportNotAllowed>(), "{err}");
    let hub = franking_room();
    hub.set_room_policy(ROOM, &room_policy(), 1).unwrap();
    let (status, body) = post(hub, &report(vec![forged])).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("report-not-allowed"), "{body}");
}
