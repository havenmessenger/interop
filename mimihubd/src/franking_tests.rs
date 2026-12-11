use super::*;
use openmls::prelude::tls_codec::Serialize as _;

const HUB_KEY_OLD: [u8; 32] = [0x11; 32];
const HUB_KEY_NEW: [u8; 32] = [0x22; 32];
const SEED_OLD: [u8; 32] = [0x33; 32];
const SEED_NEW: [u8; 32] = [0x44; 32];
const TAG: [u8; 32] = [0x5a; 32];
const SENDER: &str = "mimi://b.example/u/alice";
const ROOM: &str = "mimi://hub.example/r/room";
/// 2027-01-02, after both hub keys took effect.
const LATE: u64 = 1_798_848_000_000;
/// 2026-12-20, after the old hub key and before the new one.
const EARLY: u64 = 1_797_724_800_000;

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn key_file() -> String {
    format!(
        "[[hub_key]]\nid = \"new\"\nsince = \"2027-01-01\"\nkey = \"{}\"\n\n\
         [[hub_key]]\nid = \"old\"\nsince = \"2026-12-01\"\nkey = \"{}\"\n\n\
         [[signing_key]]\nid = \"a1\"\nseed = \"{}\"\n\n\
         [[signing_key]]\nid = \"a2\"\nseed = \"{}\"\n",
        b64(&HUB_KEY_NEW),
        b64(&HUB_KEY_OLD),
        b64(&SEED_OLD),
        b64(&SEED_NEW)
    )
}

fn keys() -> FrankingKeys {
    FrankingKeys::parse(&key_file(), "hub.example").unwrap()
}

fn public_key(seed: &[u8; 32]) -> Vec<u8> {
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
    ring::signature::KeyPair::public_key(&pair)
        .as_ref()
        .to_vec()
}

fn agent_value(seed: &[u8; 32], identity: &str) -> Vec<u8> {
    FrankingAgentData {
        franking_signature_key: VLBytes::new(public_key(seed)),
        credential: BasicCredential::new(identity.as_bytes().to_vec()).into(),
    }
    .encode()
    .unwrap()
}

/// The ServerFrankingContext, laid out by hand: each URI behind a one-byte length, then the time.
fn context(sender: &str, room: &str, at: u64) -> Vec<u8> {
    let mut out = vec![u8::try_from(sender.len()).unwrap()];
    out.extend_from_slice(sender.as_bytes());
    out.push(u8::try_from(room.len()).unwrap());
    out.extend_from_slice(room.as_bytes());
    out.extend_from_slice(&at.to_be_bytes());
    out
}

/// `SignContent { "MLS 1.0 FrankingIntegrityTBS", tbs }`, laid out by hand, verified with ring under `public_key`.
fn signature_verifies(public_key: &[u8], tbs: &[u8], signature: &[u8]) -> bool {
    let mut content = Vec::new();
    VLBytes::new(b"MLS 1.0 FrankingIntegrityTBS".to_vec())
        .tls_serialize(&mut content)
        .unwrap();
    VLBytes::new(tbs.to_vec())
        .tls_serialize(&mut content)
        .unwrap();
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
        .verify(&content, signature)
        .is_ok()
}

fn ed25519_room(keys: &FrankingKeys, seed: &[u8; 32]) -> RoomAgent {
    keys.room_agent(
        &agent_value(seed, "mimi://hub.example"),
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
    )
    .unwrap()
}

#[test]
fn a_frank_is_the_drafts_hmac_and_signature() {
    let keys = keys();
    let room = ed25519_room(&keys, &SEED_OLD);
    let frank = keys.frank(room, &TAG, SENDER, ROOM, LATE).unwrap();

    // server_frank = HMAC_SHA256(hub_key, franking_tag || context), with the key in effect at the time: the new one.
    let context = context(SENDER, ROOM, LATE);
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &HUB_KEY_NEW);
    let want = ring::hmac::sign(&key, &[TAG.as_slice(), &context].concat());
    assert_eq!(frank.server_frank.as_slice(), want.as_ref());
    assert_eq!(frank.franking_signature_ciphersuite, 0x0001);

    // Signed by the agent the room names, over server_frank, the suite and the context.
    let mut tbs = frank.server_frank.to_vec();
    tbs.extend_from_slice(&[0x00, 0x01]);
    tbs.extend_from_slice(&context);
    assert!(signature_verifies(
        &public_key(&SEED_OLD),
        &tbs,
        &frank.franking_integrity_signature
    ));
    assert!(!signature_verifies(
        &public_key(&SEED_NEW),
        &tbs,
        &frank.franking_integrity_signature
    ));
}

#[test]
fn the_hub_key_in_effect_at_acceptance_franks() {
    let keys = keys();
    let room = ed25519_room(&keys, &SEED_NEW);
    let frank = keys.frank(room, &TAG, SENDER, ROOM, EARLY).unwrap();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &HUB_KEY_OLD);
    let want = ring::hmac::sign(
        &key,
        &[TAG.as_slice(), &context(SENDER, ROOM, EARLY)].concat(),
    );
    assert_eq!(frank.server_frank.as_slice(), want.as_ref());
    // Before every key's date, nothing franks.
    assert!(keys.frank(room, &TAG, SENDER, ROOM, 0).is_err());
}

#[test]
fn only_this_hubs_own_frank_validates() {
    let keys = keys();
    let room = ed25519_room(&keys, &SEED_OLD);
    for at in [EARLY, LATE] {
        let frank = keys.frank(room, &TAG, SENDER, ROOM, at).unwrap();
        assert!(keys.validates(&frank, &TAG, SENDER, ROOM, at));
        assert!(
            !keys.validates(&frank, &TAG, SENDER, ROOM, at + 1),
            "another time"
        );
        assert!(
            !keys.validates(&frank, &[0x5b; 32], SENDER, ROOM, at),
            "another tag"
        );
        assert!(
            !keys.validates(&frank, &TAG, "mimi://b.example/u/bob", ROOM, at),
            "another sender"
        );
        assert!(
            !keys.validates(&frank, &TAG, SENDER, "mimi://hub.example/r/other", at),
            "another room"
        );
        let mut signature = frank.clone();
        signature.franking_integrity_signature[0] ^= 1;
        assert!(
            !keys.validates(&signature, &TAG, SENDER, ROOM, at),
            "a changed signature"
        );
    }
    // A frank another hub made, with its own keys, from the same message.
    let other = FrankingKeys::parse(
        &key_file().replace(&b64(&HUB_KEY_NEW), &b64(&[0x99; 32])),
        "hub.example",
    )
    .unwrap();
    let foreign = other
        .frank(ed25519_room(&other, &SEED_OLD), &TAG, SENDER, ROOM, LATE)
        .unwrap();
    assert!(!keys.validates(&foreign, &TAG, SENDER, ROOM, LATE));
}

#[test]
fn a_room_names_one_of_this_hubs_agents_or_is_refused() {
    let keys = keys();
    let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    assert!(keys
        .room_agent(&agent_value(&SEED_OLD, "mimi://hub.example"), suite)
        .is_ok());
    assert!(keys
        .room_agent(&agent_value(&SEED_NEW, "hub.example"), suite)
        .is_ok());
    assert!(keys
        .room_agent(&agent_value(&SEED_NEW, "mimi://HUB.example"), suite)
        .is_ok());
    assert_eq!(
        keys.room_agent(&agent_value(&[0x77; 32], "mimi://hub.example"), suite),
        Err(AgentRefusal::NotOurs)
    );
    assert_eq!(
        keys.room_agent(&agent_value(&SEED_OLD, "mimi://other.example"), suite),
        Err(AgentRefusal::WrongCredential)
    );
    assert_eq!(
        keys.room_agent(
            &agent_value(&SEED_OLD, "mimi://hub.example"),
            Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256
        ),
        Err(AgentRefusal::WrongSuite)
    );
    assert_eq!(
        keys.room_agent(b"not an agent", suite),
        Err(AgentRefusal::Malformed)
    );
}

#[test]
fn the_last_signing_key_listed_is_published() {
    let keys = keys();
    assert_eq!(
        keys.published_agent(),
        agent_value(&SEED_NEW, "mimi://hub.example")
    );
    assert_eq!(
        keys.summary(),
        "hub keys old, new; franking agents a1, a2 (publishing a2)"
    );
}

#[test]
fn no_error_or_debug_line_carries_a_key() {
    let secret = b64(&[0x6b; 32]);
    let files = [
        // A line the parser stops at holds a key.
        format!("[[hub_key]]\nid = \"x\"\nsince = \"2026-12-01\"\nkey = {secret}\n"),
        format!("[[hub_key]]\nid = \"x\"\nsince = \"2026-12-01\"\nkey = \"{secret}\"\nextra = 1\n"),
        format!("[[hub_key]]\nid = \"x\"\nsince = \"2026-13-01\"\nkey = \"{secret}\"\n[[signing_key]]\nid = \"y\"\nseed = \"{secret}\"\n"),
        format!("[[hub_key]]\nid = \"x\"\nsince = \"2026-12-01\"\nkey = \"{secret}=\"\n[[signing_key]]\nid = \"y\"\nseed = \"{secret}\"\n"),
        format!("[[hub_key]]\nid = \"x\"\nsince = \"2026-12-01\"\nkey = \"{secret}\"\n"),
    ];
    for file in files {
        let error = FrankingKeys::parse(&file, "hub.example")
            .unwrap_err()
            .to_string();
        assert!(!error.contains(&secret[..12]), "{error}");
    }
    let debug = format!("{:?}", keys());
    for key in [HUB_KEY_OLD, HUB_KEY_NEW, SEED_OLD, SEED_NEW] {
        assert!(!debug.contains(&b64(&key)[..12]), "{debug}");
    }
    assert!(!debug.contains("17, 17, 17"), "{debug}");
}

#[test]
fn a_key_file_needs_both_kinds_unique_and_well_formed() {
    let one_each = format!(
        "[[hub_key]]\nid = \"h\"\nsince = \"2026-12-01\"\nkey = \"{}\"\n[[signing_key]]\nid = \"s\"\nseed = \"{}\"\n",
        b64(&HUB_KEY_OLD),
        b64(&SEED_OLD)
    );
    assert!(FrankingKeys::parse(&one_each, "hub.example").is_ok());
    let no_signing = one_each.split("[[signing_key]]").next().unwrap().to_owned();
    assert!(FrankingKeys::parse(&no_signing, "hub.example").is_err());
    let short_key = one_each.replace(&b64(&HUB_KEY_OLD), &b64(&[1; 31]));
    assert!(FrankingKeys::parse(&short_key, "hub.example").is_err());
    let same_date = format!(
        "{one_each}[[hub_key]]\nid = \"h2\"\nsince = \"2026-12-01\"\nkey = \"{}\"\n",
        b64(&HUB_KEY_NEW)
    );
    assert!(FrankingKeys::parse(&same_date, "hub.example").is_err());
    let same_seed = format!(
        "{one_each}[[signing_key]]\nid = \"s2\"\nseed = \"{}\"\n",
        b64(&SEED_OLD)
    );
    assert!(FrankingKeys::parse(&same_seed, "hub.example").is_err());
}

#[test]
fn dates_are_utc_midnights() {
    assert_eq!(date_ms("1970-01-01"), Some(0));
    assert_eq!(date_ms("2000-03-01"), Some(951_868_800_000));
    assert_eq!(date_ms("2024-02-29"), Some(1_709_164_800_000));
    assert_eq!(date_ms("2027-01-01"), Some(LATE - 86_400_000));
    for bad in [
        "2023-02-29",
        "2026-00-10",
        "2026-12-32",
        "2026-1-01",
        "26-01-01",
        "2026-01-01T00",
        "1969-12-31",
    ] {
        assert_eq!(date_ms(bad), None, "{bad}");
    }
}

#[cfg(unix)]
#[test]
fn a_key_file_others_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = std::env::temp_dir().join(format!("mimihubd-franking-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("franking.toml");
    std::fs::write(&path, key_file()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let error = FrankingKeys::load(&path, "hub.example")
        .unwrap_err()
        .to_string();
    assert!(error.contains("0600"), "{error}");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(FrankingKeys::load(&path, "hub.example").is_ok());
    std::fs::remove_dir_all(&dir).unwrap();
}
