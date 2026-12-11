//! `AbuseReport` with attached `AbusiveMessage` entries (§5.9): round trip and decode bounds.

use super::*;

fn frank(byte: u8) -> Frank {
    Frank {
        server_frank: [byte; 32],
        franking_signature_ciphersuite: 1,
        franking_integrity_signature: vec![byte; 64],
    }
}

fn message(byte: u8) -> AbusiveMessage {
    AbusiveMessage {
        message_content: vec![byte; 40],
        frank: frank(byte),
        accepted_timestamp: 1_700_000_000_000 + u64::from(byte),
    }
}

fn report(messages: Vec<AbusiveMessage>) -> AbuseReport {
    AbuseReport {
        reporting_user: IdentifierUri("mimi://a.example/u/alice".to_string()),
        alleged_abuser_uri: IdentifierUri("mimi://b.example/u/mallory".to_string()),
        reason_code: ABUSE_TYPE_RESERVED,
        note: "abuse".to_string(),
        messages,
    }
}

#[test]
fn a_report_with_messages_round_trips() {
    let r = report(vec![message(1), message(2), message(3)]);
    let encoded = r.encode().unwrap();
    assert_eq!(AbuseReport::decode(&encoded).unwrap(), r);
}

#[test]
fn an_abusive_message_is_content_then_frank_then_timestamp() {
    let m = message(7);
    let mut out = Vec::new();
    m.encode(&mut out).unwrap();
    let mut expected = vec![40u8];
    expected.extend_from_slice(&[7u8; 40]);
    m.frank.encode(&mut expected).unwrap();
    expected.extend_from_slice(&m.accepted_timestamp.to_be_bytes());
    assert_eq!(out, expected);
    assert_eq!(AbusiveMessage::decode_prefix(&out).unwrap(), (m, out.len()));
}

#[test]
fn the_most_messages_a_report_carries_is_bounded() {
    let at_limit = report((0..MAX_ABUSIVE_MESSAGES as u8).map(message).collect());
    assert_eq!(
        AbuseReport::decode(&at_limit.encode().unwrap())
            .unwrap()
            .messages
            .len(),
        MAX_ABUSIVE_MESSAGES
    );
    let over = report((0..=MAX_ABUSIVE_MESSAGES as u8).map(message).collect());
    let err = AbuseReport::decode(&over.encode().unwrap()).expect_err("one message too many");
    assert!(matches!(
        err,
        WireError::RunBudgetExceeded {
            what: "messages",
            ..
        }
    ));
}

#[test]
fn a_message_cut_short_is_refused() {
    let r = report(vec![message(1)]);
    let encoded = r.encode().unwrap();
    // The single message's encoding, without its last timestamp byte, inside a messages<V> of that length.
    let mut one = Vec::new();
    message(1).encode(&mut one).unwrap();
    one.pop();
    let err = AbusiveMessage::decode_run(&one).expect_err("a truncated timestamp");
    assert!(matches!(
        err,
        WireError::Codec {
            what: "accepted_timestamp",
            ..
        }
    ));
    // And the whole report with a byte removed from inside the run no longer decodes.
    let mut broken = encoded.clone();
    broken.remove(broken.len() - 2);
    assert!(AbuseReport::decode(&broken).is_err());
}
