//! The client lane end to end through its router: requests signed as the client-facing service signs them, for one user
//! of this provider, and what the lane lets that user do.

use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use super::now_unix;
use super::tests::real_keypackage_for;
use crate::client_http::{build_client_router, UserCap, REQUESTS_PER_USER_PER_MINUTE};
use crate::client_lane::ClientLaneAuth;
use crate::http::SharedProvider;
use crate::signature::{NonceLedger, PeerKeys};
use crate::Provider;

const DOMAIN: &str = "havenmessenger.com";
const HOST: &str = "hub.example:8450";
const BOB: &str = "mimi://havenmessenger.com/u/bob";
const ALICE: &str = "mimi://havenmessenger.com/u/alice";

static NONCES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The client-facing service's key, and a lane whose key file holds its public half.
pub(super) struct Lane {
    pub(super) key: Ed25519KeyPair,
    pub(super) router: Router,
    pub(super) provider: SharedProvider,
    dir: std::path::PathBuf,
}

impl Drop for Lane {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

pub(super) fn lane(test: &str) -> Lane {
    lane_with(test, crate::client_lane_rooms::LaneRoomProfile::neutral())
}

/// [`lane`], with `rooms` as the deployment's lane room profile.
pub(super) fn lane_with(test: &str, rooms: crate::client_lane_rooms::LaneRoomProfile) -> Lane {
    lane_at(test, DOMAIN, rooms)
}

/// [`lane_with`], for a hub of `domain`.
pub(super) fn lane_at(
    test: &str,
    domain: &str,
    rooms: crate::client_lane_rooms::LaneRoomProfile,
) -> Lane {
    lane_reaching(test, domain, rooms, None)
}

/// [`lane_at`], for a hub whose outbound requests go through `access` when it is given.
pub(super) fn lane_reaching(
    test: &str,
    domain: &str,
    rooms: crate::client_lane_rooms::LaneRoomProfile,
    access: Option<Arc<crate::peer_directory::PeerAccess>>,
) -> Lane {
    let mut hub = Provider::in_memory(domain).expect("provider");
    if let Some(access) = access {
        hub = hub.with_peer_access(access);
    }
    lane_over(test, hub, rooms)
}

/// The directory a lane for `test` keeps its files in, removed when the lane is dropped.
fn lane_dir(test: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("mimi-lane-http-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

/// A lane over `hub`, a provider the test opened.
pub(super) fn lane_over(
    test: &str,
    hub: Provider,
    rooms: crate::client_lane_rooms::LaneRoomProfile,
) -> Lane {
    let key = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).expect("seed");
    let dir = lane_dir(test);
    let path = dir.join("lane_keys.json");
    std::fs::write(
        &path,
        format!(
            r#"{{"lane1._mimi.client-lane": "{}"}}"#,
            STANDARD.encode(key.public_key().as_ref())
        ),
    )
    .expect("key file");
    let domain = hub.domain.clone();
    let provider: SharedProvider = Arc::new(Mutex::new(hub));
    let auth = Arc::new(ClientLaneAuth {
        keys: PeerKeys::from_file(Some(path)),
        nonces: NonceLedger::default(),
        started_unix: i64::try_from(seconds()).unwrap_or(0) - 10,
        domain,
    });
    Lane {
        key,
        router: build_client_router(provider.clone(), auth, rooms),
        provider,
        dir,
    }
}

/// A request to `route` for `user`, signed with `key` as the client-facing service signs it.
pub(super) fn signed(key: &Ed25519KeyPair, route: &str, user: &str, body: &str) -> Request<Body> {
    let path = format!("/mimi/client/v1/{route}");
    let digest = format!(
        "sha-256=:{}:",
        STANDARD.encode(Sha256::digest(body.as_bytes()))
    );
    // A fresh nonce for every request, as the service makes them: the lane refuses one it has seen.
    let count = NONCES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nonce = URL_SAFE_NO_PAD.encode(Sha256::digest(
        format!("{route}{user}{body}{count}").as_bytes(),
    ))[..22]
        .to_string();
    let params = format!(
        r#"("@method" "@target-uri" "content-digest" "mimi-client-user" "mimi-client-device");created={};nonce="{nonce}";keyid="lane1";tag="mimi-client-lane""#,
        seconds()
    );
    let base = format!(
        "\"@method\": POST\n\"@target-uri\": https://{HOST}{path}\n\"content-digest\": {digest}\n\"mimi-client-user\": {user}\n\"mimi-client-device\": dev-1\n\"@signature-params\": {params}"
    );
    let signature = STANDARD.encode(key.sign(base.as_bytes()).as_ref());
    Request::builder()
        .method("POST")
        .uri(&path)
        .header("host", HOST)
        .header("content-digest", digest)
        .header("mimi-client-user", user)
        .header("mimi-client-device", "dev-1")
        .header("signature-input", format!("haven={params}"))
        .header("signature", format!("haven=:{signature}:"))
        .body(Body::from(body.to_string()))
        .expect("request")
}

pub(super) async fn call(
    router: &Router,
    request: Request<Body>,
) -> (StatusCode, serde_json::Value) {
    let response = router.clone().oneshot(request).await.expect("answer");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// A KeyPackage whose credential is of a type the hub does not read is refused, 400 `credential-not-supported`, even
/// when its content is the user's URI: it names no user, and nothing in the request is stored. The same user's Basic
/// KeyPackage is taken. Revert check: skip the credential-type check, and it is answered as a KeyPackage that names
/// someone else (`material-not-accepted`).
#[tokio::test]
async fn a_key_package_with_a_credential_the_hub_does_not_read_is_refused() {
    use openmls::prelude::{Credential, CredentialType};
    let lane = lane("publish-unread-credential");
    let unread = STANDARD.encode(crate::mls_fixtures::key_package_carrying(Credential::new(
        CredentialType::Other(0xF0F0),
        BOB.as_bytes().to_vec(),
    )));
    let (status, answer) = call(
        &lane.router,
        signed(
            &lane.key,
            "publishKeyPackages",
            BOB,
            &format!(r#"{{"key_packages":["{unread}"]}}"#),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(
        answer["type"]
            .as_str()
            .is_some_and(|t| t.ends_with("#credential-not-supported")),
        "PLANT-LANE-UNREAD-CREDENTIAL: {answer}"
    );
    let stored = lane
        .provider
        .lock()
        .unwrap()
        .lane_key_package_count(BOB, None, now_unix())
        .unwrap();
    assert_eq!(stored, (0, false), "nothing was stored");
    let bobs = STANDARD.encode(real_keypackage_for(BOB.as_bytes()));
    let (status, _) = call(
        &lane.router,
        signed(
            &lane.key,
            "publishKeyPackages",
            BOB,
            &format!(r#"{{"key_packages":["{bobs}"]}}"#),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Bob's Basic KeyPackage is taken, so the refusal above is the credential's"
    );
}

/// A did_webvh KeyPackage is bound to the user its log names, for the key its leaf carries: Bob's own is stored, and
/// one whose log names Alice is refused, as a Basic one naming her would be.
#[tokio::test]
async fn a_did_webvh_key_package_is_bound_to_the_user_its_log_names() {
    use openmls::prelude::tls_codec::Serialize as _;
    let lane = lane("publish-did-webvh");
    let encode = |member: crate::mls_fixtures::Member| {
        STANDARD.encode(member.key_package().tls_serialize_detached().unwrap())
    };
    let bobs = encode(crate::mls_fixtures::Member::did_webvh(BOB, "bob"));
    let alices = encode(crate::mls_fixtures::Member::did_webvh(ALICE, "alice"));
    let publish = |kp: &str| {
        signed(
            &lane.key,
            "publishKeyPackages",
            BOB,
            &format!(r#"{{"key_packages":["{kp}"]}}"#),
        )
    };
    let (status, answer) = call(&lane.router, publish(&bobs)).await;
    assert_eq!(
        (status, answer["count"].as_u64()),
        (StatusCode::OK, Some(1)),
        "PLANT-LANE-DIDWEBVH-PUBLISH: {answer}"
    );
    let (status, answer) = call(&lane.router, publish(&alices)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(answer["type"]
        .as_str()
        .is_some_and(|t| t.ends_with("#material-not-accepted")));
}

/// The user publishes their own KeyPackage, and it is stored under their name here, where a peer's keyMaterial claim
/// looks for it. Revert check: skip the credential check, and Alice's KeyPackage is stored for Bob.
#[tokio::test]
async fn a_user_publishes_only_their_own_key_packages() {
    let lane = lane("publish");
    let bobs = STANDARD.encode(real_keypackage_for(BOB.as_bytes()));
    let alices = STANDARD.encode(real_keypackage_for(ALICE.as_bytes()));
    let (status, answer) = call(
        &lane.router,
        signed(
            &lane.key,
            "publishKeyPackages",
            BOB,
            &format!(r#"{{"key_packages":["{bobs}"]}}"#),
        ),
    )
    .await;
    assert_eq!(
        (status, answer["count"].as_u64()),
        (StatusCode::OK, Some(1))
    );
    let (status, _) = call(
        &lane.router,
        signed(
            &lane.key,
            "publishKeyPackages",
            BOB,
            &format!(r#"{{"key_packages":["{alices}"]}}"#),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "PLANT-LANE-CREDENTIAL: a KeyPackage naming another user was accepted"
    );
    let claimed = lane
        .provider
        .lock()
        .expect("lock")
        .serve_key_material("bob", now_unix())
        .expect("claim");
    assert!(
        claimed.is_some(),
        "Bob's KeyPackage is claimable under his name"
    );
    let (status, answer) = call(
        &lane.router,
        signed(&lane.key, "withdrawKeyPackages", BOB, "{}"),
    )
    .await;
    assert_eq!(
        (status, answer["count"].as_u64()),
        (StatusCode::OK, Some(0))
    );
}

/// Withdrawing removes what is published, so no one can add the user any more.
#[tokio::test]
async fn withdrawing_leaves_nothing_to_claim() {
    let lane = lane("withdraw");
    let bobs = STANDARD.encode(real_keypackage_for(BOB.as_bytes()));
    call(
        &lane.router,
        signed(
            &lane.key,
            "publishKeyPackages",
            BOB,
            &format!(r#"{{"key_packages":["{bobs}","{bobs}"]}}"#),
        ),
    )
    .await;
    let (status, answer) = call(
        &lane.router,
        signed(&lane.key, "withdrawKeyPackages", BOB, "{}"),
    )
    .await;
    assert_eq!(
        (status, answer["count"].as_u64()),
        (StatusCode::OK, Some(2))
    );
    let left = lane
        .provider
        .lock()
        .expect("lock")
        .serve_key_material("bob", now_unix())
        .expect("claim");
    assert!(left.is_none());
}

/// The inbox reads both forms a user's items are queued under, leaves them in place, and an ack removes only what it
/// names; another user's items are never in the page. Revert check: delete on fetch, and the second fetch is empty.
#[tokio::test]
async fn the_inbox_is_read_then_acknowledged() {
    let lane = lane("inbox");
    {
        let p = lane.provider.lock().expect("lock");
        // Alice's item first, so an ack that ignored whose items it removes would take it with Bob's.
        p.store
            .enqueue_message("alice", b"not-bobs", now_unix())
            .expect("queue");
        p.store
            .enqueue_welcome("bob", b"welcome-1", now_unix())
            .expect("queue");
        p.store
            .enqueue_message(BOB, b"commit-1", now_unix())
            .expect("queue");
        p.store
            .enqueue_message("bob", b"message-2", now_unix())
            .expect("queue");
    }
    let fetch = || {
        signed(
            &lane.key,
            "inboxFetch",
            BOB,
            r#"{"after_welcome":0,"after_message":0,"limit":10}"#,
        )
    };
    let (status, page) = call(&lane.router, fetch()).await;
    assert_eq!(status, StatusCode::OK);
    let bytes = |items: &serde_json::Value| -> Vec<Vec<u8>> {
        items
            .as_array()
            .expect("items")
            .iter()
            .map(|item| {
                STANDARD
                    .decode(item["bytes"].as_str().expect("bytes"))
                    .expect("b64")
            })
            .collect()
    };
    assert_eq!(bytes(&page["welcomes"]), vec![b"welcome-1".to_vec()]);
    assert_eq!(
        bytes(&page["messages"]),
        vec![b"commit-1".to_vec(), b"message-2".to_vec()],
        "both forms, in order, and none of Alice's"
    );
    let (_, again) = call(&lane.router, fetch()).await;
    assert_eq!(
        bytes(&again["messages"]).len(),
        2,
        "PLANT-LANE-PEEK: a fetch removed what it read"
    );
    let first_message = page["messages"][0]["seq"].as_i64().expect("seq");
    let welcome = page["welcomes"][0]["seq"].as_i64().expect("seq");
    let (status, acked) = call(
        &lane.router,
        signed(
            &lane.key,
            "inboxAck",
            BOB,
            &format!(r#"{{"welcomes_up_to":{welcome},"messages_up_to":{first_message}}}"#),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (acked["welcomes"].as_u64(), acked["messages"].as_u64()),
        (Some(1), Some(1))
    );
    let (_, after) = call(&lane.router, fetch()).await;
    assert_eq!(bytes(&after["messages"]), vec![b"message-2".to_vec()]);
    assert!(bytes(&after["welcomes"]).is_empty());
    let alices = lane
        .provider
        .lock()
        .expect("lock")
        .lane_inbox(ALICE, 0, 0, None, 10)
        .expect("alice");
    assert_eq!(
        alices.messages.len(),
        1,
        "PLANT-LANE-ACK-USER: Bob's ack removed Alice's item"
    );
}

/// No lane signature, or one for a user of another provider, reaches nothing.
#[tokio::test]
async fn an_unsigned_or_foreign_request_is_refused() {
    let lane = lane("refused");
    let unsigned = Request::builder()
        .method("POST")
        .uri("/mimi/client/v1/inboxFetch")
        .header("host", HOST)
        .header("mimi-client-user", BOB)
        .body(Body::from("{}"))
        .expect("request");
    assert_eq!(
        call(&lane.router, unsigned).await.0,
        StatusCode::UNAUTHORIZED
    );
    let foreign = signed(&lane.key, "inboxFetch", "mimi://other.example/u/bob", "{}");
    assert_eq!(
        call(&lane.router, foreign).await.0,
        StatusCode::UNAUTHORIZED
    );
    let other_key = Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).expect("seed");
    let wrong_key = signed(&other_key, "inboxFetch", BOB, "{}");
    assert_eq!(
        call(&lane.router, wrong_key).await.0,
        StatusCode::UNAUTHORIZED
    );
}

/// A lane user past the per-minute cap is answered 429 `client-rate-limited` with `Retry-After`, the seconds left in the
/// minute. The loop stops at the first 429, so a minute that turns over mid-loop only makes it longer. Revert check:
/// answer the 429 without the header, and the client has only the detail text to go on.
#[tokio::test]
async fn a_lane_user_past_the_cap_is_told_when_to_retry() {
    let lane = lane("rate-retry-after");
    let mut refused = None;
    for _ in 0..2 * REQUESTS_PER_USER_PER_MINUTE + 2 {
        let response = lane
            .router
            .clone()
            .oneshot(signed(&lane.key, "consentReceived", BOB, "{}"))
            .await
            .expect("answer");
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            refused = Some(response);
            break;
        }
    }
    let refused = refused.expect("the cap never refused");
    let wait = refused
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .map(|value| value.to_str().unwrap().parse::<u64>().unwrap());
    assert!(
        matches!(wait, Some(1..=60)),
        "PLANT-LANE-RETRY-AFTER: the lane's 429 does not say when the minute ends: {wait:?}"
    );
}

/// The per-user cap counts each user on their own and starts again each UTC minute; a refusal says how many seconds
/// are left in the minute. Revert check: answer a whole minute, and a refusal at :05 says 60, not 55.
#[test]
fn the_per_user_cap_is_per_user_and_per_minute() {
    let cap = UserCap::default();
    for _ in 0..REQUESTS_PER_USER_PER_MINUTE {
        assert!(cap.admit(BOB, 600).is_ok());
    }
    assert!(cap.admit(BOB, 600).is_err(), "PLANT-LANE-CAP: past the cap");
    assert_eq!(
        cap.admit(BOB, 605),
        Err(55),
        "PLANT-LANE-CAP-WAIT: not the seconds left in the minute"
    );
    assert_eq!(cap.admit(BOB, 659), Err(1));
    assert!(
        cap.admit(ALICE, 600).is_ok(),
        "another user is counted apart"
    );
    assert!(cap.admit(BOB, 660).is_ok(), "a new minute starts again");
}

/// With reuse on, Bob publishes a one-time KeyPackage and a last-resort one: the one-time one is handed out first, then
/// the last-resort one, and again, and the count Bob's client reads says what is left. Revert check: store every published KeyPackage
/// as one-time, and the last-resort one is gone after its first claim.
#[tokio::test]
async fn a_published_last_resort_key_package_is_handed_out_last_and_kept() {
    use openmls::prelude::tls_codec::Serialize as _;
    use openmls::prelude::KeyPackage;
    let lane = lane("last-resort");
    // A deployment that turns reuse on (MIMI_LAST_RESORT_REUSE); the default hands a last-resort KeyPackage out once.
    {
        let mut hub = lane.provider.lock().expect("lock");
        let placeholder = Provider::in_memory(DOMAIN).expect("provider");
        let current = std::mem::replace(&mut *hub, placeholder);
        *hub = current.with_last_resort_reuse(true);
    }
    let bob = crate::mls_fixtures::Member::new(BOB);
    let last = KeyPackage::builder()
        .leaf_node_capabilities(crate::mls_fixtures::capabilities())
        .mark_as_last_resort()
        .build(
            crate::mls_fixtures::SUITE,
            &bob.provider,
            &bob.signer,
            bob.credential.clone(),
        )
        .unwrap()
        .key_package()
        .tls_serialize_detached()
        .unwrap();
    let one = real_keypackage_for(BOB.as_bytes());
    let body = format!(
        r#"{{"key_packages":["{}","{}"]}}"#,
        STANDARD.encode(&last),
        STANDARD.encode(&one)
    );
    let (status, _) = call(
        &lane.router,
        signed(&lane.key, "publishKeyPackages", BOB, &body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let count =
        |answer: &serde_json::Value| (answer["one_time"].as_u64(), answer["last_resort"].as_bool());
    let (status, answer) = call(
        &lane.router,
        signed(&lane.key, "keyPackageCount", BOB, "{}"),
    )
    .await;
    assert_eq!(
        (status, count(&answer)),
        (StatusCode::OK, (Some(1), Some(true))),
        "PLANT-HUB-KP-MARKED: the published last-resort KeyPackage is stored as one"
    );
    let serve = || {
        lane.provider
            .lock()
            .expect("lock")
            .serve_key_material("bob", now_unix())
            .expect("claim")
    };
    assert_eq!(serve(), Some(one), "the one-time KeyPackage first");
    assert_eq!(serve().as_deref(), Some(last.as_slice()));
    assert_eq!(
        serve().as_deref(),
        Some(last.as_slice()),
        "the last-resort KeyPackage is handed out again"
    );
    let (_, answer) = call(
        &lane.router,
        signed(&lane.key, "keyPackageCount", BOB, "{}"),
    )
    .await;
    assert_eq!(count(&answer), (Some(0), Some(true)));
}

/// A Welcome item names the room the hub queued it for, so the user's client knows which room it joins; a Welcome
/// queued with no room (the compatibility lane's relay) leaves the key out. Revert check: drop `room` from the item.
#[tokio::test]
async fn a_welcome_item_names_its_room() {
    let lane = lane("inbox-room");
    {
        let p = lane.provider.lock().expect("lock");
        p.store
            .enqueue_room_welcome(
                "bob",
                Some("mimi://havenmessenger.com/r/lounge"),
                b"welcome-1",
                None,
                now_unix(),
            )
            .expect("queue");
        p.store
            .enqueue_welcome("bob", b"welcome-2", now_unix())
            .expect("queue");
    }
    let (status, page) = call(
        &lane.router,
        signed(
            &lane.key,
            "inboxFetch",
            BOB,
            r#"{"after_welcome":0,"after_message":0,"limit":10}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = page["welcomes"].as_array().expect("items");
    assert_eq!(items.len(), 2);
    assert_eq!(
        items[0]["room"], "mimi://havenmessenger.com/r/lounge",
        "PLANT-WELCOME-ROOM-LANE: the Welcome item names no room"
    );
    assert!(
        items[1].get("room").is_none(),
        "a Welcome queued without a room has no room key"
    );
}

/// A hub.db the store wrote before Welcomes carried a room (`tests/fixtures/hub_before_welcome_room.sql`, made by that
/// store's own code): this store opens it, its queued Welcomes read back with no room, and inboxFetch still serves
/// them and its message, beside a Welcome queued after the upgrade that names its room.
#[tokio::test]
async fn an_older_hubs_queued_welcomes_still_come_through_the_inbox() {
    let test = "older-hub";
    let path = lane_dir(test).join("hub.db");
    rusqlite::Connection::open(&path)
        .expect("db")
        .execute_batch(include_str!(
            "../tests/fixtures/hub_before_welcome_room.sql"
        ))
        .expect("fixture");
    let hub = Provider::open(DOMAIN, path.to_str().expect("path")).expect("open");
    let rooms: Vec<Option<String>> = hub
        .store
        .peek_queue(crate::store::QueueKind::Welcomes, &["bob", "bob"], 0, 10)
        .expect("peek")
        .into_iter()
        .map(|item| item.room)
        .collect();
    assert_eq!(
        rooms,
        vec![None, None],
        "the older Welcomes read back with no room"
    );
    hub.store
        .enqueue_room_welcome(
            "bob",
            Some("mimi://havenmessenger.com/r/lounge"),
            b"new-welcome",
            None,
            now_unix(),
        )
        .expect("queue");
    let lane = lane_over(
        test,
        hub,
        crate::client_lane_rooms::LaneRoomProfile::neutral(),
    );
    let (status, page) = call(
        &lane.router,
        signed(
            &lane.key,
            "inboxFetch",
            BOB,
            r#"{"after_welcome":0,"after_message":0,"limit":10}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let welcomes = page["welcomes"].as_array().expect("welcomes");
    let bytes: Vec<Vec<u8>> = welcomes
        .iter()
        .map(|item| {
            STANDARD
                .decode(item["bytes"].as_str().expect("bytes"))
                .expect("base64")
        })
        .collect();
    assert_eq!(
        bytes,
        vec![
            b"old-welcome-1".to_vec(),
            b"old-welcome-2".to_vec(),
            b"new-welcome".to_vec()
        ],
        "PLANT-WELCOME-ROOM-FIXTURE: the older Welcomes no longer come through the inbox"
    );
    assert!(welcomes[0].get("room").is_none() && welcomes[1].get("room").is_none());
    assert_eq!(welcomes[2]["room"], "mimi://havenmessenger.com/r/lounge");
    let messages = page["messages"].as_array().expect("messages");
    assert_eq!(messages.len(), 1, "the older message still comes through");
}
