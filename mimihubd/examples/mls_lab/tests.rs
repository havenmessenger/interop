//! The lab's `receive` op, driven through the same JSON lines a walk sends.

use serde_json::{json, Value};

use super::Lab;

pub(crate) const ROOM: &str = "mimi://hub.example/r/lab";
pub(crate) const ALICE: &str = "mimi://a.example/u/alice";
pub(crate) const BOB: &str = "mimi://b.example/u/bob";
pub(crate) const CAROL: &str = "mimi://a.example/u/carol";

pub(crate) fn ask(lab: &mut Lab, request: Value) -> Value {
    lab.answer(&request.to_string())
}

pub(crate) fn ok(lab: &mut Lab, request: Value) -> Value {
    let answer = ask(lab, request.clone());
    assert_eq!(answer["ok"], true, "{request} -> {answer}");
    answer
}

pub(crate) fn bytes(answer: &Value, field: &str) -> String {
    answer[field].as_str().expect("bytes").to_string()
}

/// Alice makes the room and adds Bob, who joins: the room's group at epoch 1 with both of them.
pub(crate) fn room_of_two(lab: &mut Lab) {
    ok(
        lab,
        json!({"op": "create", "room": ROOM, "creator": ALICE, "creator_role": 2, "components": []}),
    );
    ok(
        lab,
        json!({"op": "add", "by": ALICE, "joiner": BOB, "role": 3}),
    );
    ok(lab, json!({"op": "accepted", "by": ALICE}));
}

pub(crate) fn send(lab: &mut Lab, by: &str, text: &str) -> String {
    bytes(
        &ok(lab, json!({"op": "message", "by": by, "text": text})),
        "bytes",
    )
}

/// A member reads another's message, a Commit adding a third member moves its group to the committer's epoch with the
/// new member listed, and the member then reads what was sent in that epoch.
fn reads_across_a_commit(did_webvh: bool) {
    let mut lab = Lab::new(did_webvh);
    room_of_two(&mut lab);

    let hello = send(&mut lab, ALICE, "hello bob");
    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": hello}),
    );
    assert_eq!(read["kind"], "application");
    assert_eq!(read["text"], "hello bob");
    if !did_webvh {
        assert_eq!(read["sender"], ALICE);
    }

    let add = ok(
        &mut lab,
        json!({"op": "add", "by": ALICE, "joiner": CAROL, "role": 3}),
    );
    ok(&mut lab, json!({"op": "accepted", "by": ALICE}));
    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": bytes(&add, "commit")}),
    );
    assert_eq!(read["kind"], "commit");
    assert_eq!(
        read["epoch"], 2,
        "PLANT-RECEIVE-SKIPS-COMMIT: the Commit left the reader's group where it was: {read}"
    );
    assert_eq!(read["active"], true);
    assert_eq!(
        read["listed"],
        json!([[ALICE, 2], [BOB, 3], [CAROL, 3]]),
        "the list after the Commit is the one its update leaves"
    );

    let after = send(&mut lab, ALICE, "welcome carol");
    let read = ask(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": after.clone()}),
    );
    assert_eq!(
        read["text"], "welcome carol",
        "PLANT-RECEIVE-SKIPS-COMMIT: a member that took a Commit cannot read the next epoch: {read}"
    );
    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": CAROL, "message": after}),
    );
    assert_eq!(read["text"], "welcome carol");

    let reply = send(&mut lab, BOB, "hi both");
    for user in [ALICE, CAROL] {
        let read = ok(
            &mut lab,
            json!({"op": "receive", "user": user, "message": reply.clone()}),
        );
        assert_eq!(read["text"], "hi both");
    }
}

#[test]
fn a_member_reads_messages_and_takes_a_commit_that_adds_a_member() {
    reads_across_a_commit(false);
}

/// The same with `did_webvh` members: the add's Commit also updates the `did_webvh_heads` record, which the reader
/// resolves by merging the new head in.
#[test]
fn a_did_webvh_member_takes_a_commit_that_updates_the_heads_record() {
    reads_across_a_commit(true);
}

/// A member of another provider joins later, from the Welcome and tree its own hub's inbox gives (`accepted` with
/// `remote`, then `join` with the `ratchet_tree_option`), and then reads the room.
#[test]
fn a_remote_joiner_joins_with_the_inbox_tree_and_reads_the_room() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use mimi_core::protocol_wire::HandshakeBundle;

    let mut lab = Lab::new(false);
    ok(
        &mut lab,
        json!({"op": "create", "room": ROOM, "creator": ALICE, "creator_role": 2, "components": []}),
    );
    let add = ok(
        &mut lab,
        json!({"op": "add", "by": ALICE, "joiner": BOB, "role": 3}),
    );
    ok(
        &mut lab,
        json!({"op": "accepted", "by": ALICE, "remote": true}),
    );
    let bundle = STANDARD.decode(bytes(&add, "bytes")).expect("b64");
    let commit = match HandshakeBundle::decode(&bundle, &[0x0001]).expect("a bundle") {
        HandshakeBundle::Commit {
            welcome,
            ratchet_tree_option,
            ..
        } => Some((welcome, ratchet_tree_option)),
        HandshakeBundle::Proposal { .. } => None,
    };
    let (welcome, ratchet_tree_option) = commit.expect("an add's bundle is a Commit");
    let welcome = welcome.expect("an add's bundle carries its Welcome");
    let joined = ok(
        &mut lab,
        json!({"op": "join", "user": BOB, "welcome": STANDARD.encode(welcome),
        "ratchet_tree_option": STANDARD.encode(ratchet_tree_option)}),
    );
    assert_eq!(joined["epoch"], 1);

    let hello = send(&mut lab, ALICE, "across providers");
    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": hello}),
    );
    assert_eq!(read["text"], "across providers");
    let reply = send(&mut lab, BOB, "read you");
    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": ALICE, "message": reply}),
    );
    assert_eq!(read["text"], "read you");
    assert_eq!(read["sender"], BOB);
}

pub(crate) fn refusal(lab: &mut Lab, request: Value) -> String {
    let answer = ask(lab, request.clone());
    assert_eq!(answer["ok"], false, "{request} was taken: {answer}");
    answer["error"].as_str().expect("an error").to_string()
}

#[test]
fn receive_refuses_by_name_what_a_member_cannot_read() {
    let mut lab = Lab::new(false);
    room_of_two(&mut lab);
    let hello = send(&mut lab, ALICE, "hello");

    let why = refusal(
        &mut lab,
        json!({"op": "receive", "user": "mimi://c.example/u/dave", "message": hello.clone()}),
    );
    assert!(why.contains("no such member"), "{why}");

    let own = send(&mut lab, BOB, "mine");
    let why = refusal(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": own}),
    );
    assert!(why.contains("own message"), "{why}");

    let why = refusal(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": "AAEC"}),
    );
    assert!(why.contains("not an MLSMessage"), "{why}");

    let key_package = bytes(
        &ok(&mut lab, json!({"op": "key_package", "user": CAROL})),
        "bytes",
    );
    let why = refusal(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": key_package}),
    );
    assert!(
        why.contains("not an MLSMessage") || why.contains("not a PublicMessage"),
        "{why}"
    );

    // Carol has keys but no group.
    let why = refusal(
        &mut lab,
        json!({"op": "receive", "user": CAROL, "message": hello.clone()}),
    );
    assert!(why.contains("not in the group"), "{why}");

    // A message of another room's group.
    let mut other = Lab::new(false);
    ok(
        &mut other,
        json!({"op": "create", "room": "mimi://hub.example/r/other", "creator": ALICE, "creator_role": 2,
        "components": []}),
    );
    let elsewhere = send(&mut other, ALICE, "elsewhere");
    let why = refusal(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": elsewhere}),
    );
    assert!(why.contains("another group's message"), "{why}");

    // The refusals left Bob's group as it was.
    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": hello}),
    );
    assert_eq!(read["text"], "hello");
}

/// A message sent as MIMI content is read as its text part, with the part's content type; one sent as bare text is
/// read as that text, with none.
#[test]
fn a_message_sent_as_mimi_content_is_read_as_its_text() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let mut lab = Lab::new(false);
    room_of_two(&mut lab);
    let sent = ok(
        &mut lab,
        json!({"op": "message", "by": ALICE, "text": "hello as content", "content": true}),
    );
    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": bytes(&sent, "bytes")}),
    );
    assert_eq!(
        read["text"], "hello as content",
        "PLANT-CONTENT-READ-RAW: MIMI content was answered as its raw bytes: {read}"
    );
    assert_eq!(read["content_type"], super::content::TEXT_TYPE);
    let body = STANDARD.decode(bytes(&read, "bytes")).expect("b64");
    let content = mimi_core::content::from_content08_cbor(&body).expect("MIMI content on the wire");
    assert_eq!(content.salt.len(), 16);

    let plain = send(&mut lab, ALICE, "plain");
    let read = ok(
        &mut lab,
        json!({"op": "receive", "user": BOB, "message": plain}),
    );
    assert_eq!(read["text"], "plain");
    assert!(read["content_type"].is_null());
}

/// A keyMaterial answer that names the client by its own URI decodes as `Clients`; the lab takes the KeyPackage of the
/// first client that answered success and adds the joiner from it.
#[test]
fn a_key_material_answer_naming_a_client_gives_the_key_package_for_an_add() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use mimi_core::protocol_wire::{
        ClientKeyMaterial, IdentifierUri, KeyMaterialClientCode, KeyMaterialResponse,
        KeyMaterialUserCode,
    };
    let mut lab = Lab::new(false);
    ok(
        &mut lab,
        json!({"op": "create", "room": ROOM, "creator": ALICE, "creator_role": 2, "components": []}),
    );
    let key_package = STANDARD
        .decode(bytes(
            &ok(&mut lab, json!({"op": "key_package", "user": BOB})),
            "bytes",
        ))
        .expect("b64");
    let client = |status, key_package: Option<Vec<u8>>| ClientKeyMaterial {
        status,
        client_uri: IdentifierUri(format!("{BOB}/d/1")),
        key_package,
        capabilities: None,
    };
    let answer = KeyMaterialResponse::Clients {
        user_uri: IdentifierUri(BOB.to_string()),
        user_status: KeyMaterialUserCode::PartialSuccess,
        clients: vec![
            client(KeyMaterialClientCode::KeyMaterialExhausted, None),
            client(KeyMaterialClientCode::Success, Some(key_package)),
        ],
    }
    .encode()
    .expect("an answer");
    ok(
        &mut lab,
        json!({"op": "km_response", "joiner": BOB, "response": STANDARD.encode(&answer)}),
    );
    assert!(
        lab.fetched.contains_key(BOB),
        "PLANT-CLIENTS-FORM-IGNORED: the answer's KeyPackage was not kept"
    );
    ok(
        &mut lab,
        json!({"op": "add", "by": ALICE, "joiner": BOB, "role": 3}),
    );

    let exhausted = KeyMaterialResponse::Clients {
        user_uri: IdentifierUri(BOB.to_string()),
        user_status: KeyMaterialUserCode::PartialSuccess,
        clients: vec![client(KeyMaterialClientCode::KeyMaterialExhausted, None)],
    }
    .encode()
    .expect("an answer");
    let why = refusal(
        &mut lab,
        json!({"op": "km_response", "joiner": CAROL, "response": STANDARD.encode(&exhausted)}),
    );
    assert!(why.contains("no KeyPackage"), "{why}");
}
