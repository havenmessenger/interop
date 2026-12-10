//! `SubmitMessageResponse` success with and without a `Frank` (protocol-07 §5.4): a frank a hub returns is read and kept
//! as sent, one cut short or followed by more bytes is refused.

use super::*;

fn frank() -> Frank {
    Frank {
        server_frank: [0x11; 32],
        franking_signature_ciphersuite: 0x0001,
        franking_integrity_signature: b"signature".to_vec(),
    }
}

/// Success with a frank reads back with that frank, field by field; without one, with none. Revert check: refuse a
/// present frank, and the franked answer fails to decode.
#[test]
fn a_success_with_a_frank_is_read_with_it() {
    let franked = SubmitMessageResponse::Accepted {
        accepted_timestamp: 7,
        frank: Some(frank()),
    };
    let bytes = franked.encode();
    // mls10, accepted, the timestamp, the presence tag 1, server_frank, the suite, the signature as <V>.
    let mut want = vec![0x01, 0x00];
    want.extend_from_slice(&7u64.to_be_bytes());
    want.push(1);
    want.extend_from_slice(&[0x11; 32]);
    want.extend_from_slice(&[0x00, 0x01]);
    want.push(9);
    want.extend_from_slice(b"signature");
    assert_eq!(bytes, want);
    let read = SubmitMessageResponse::decode(&bytes);
    assert_eq!(
        read.as_ref().ok(),
        Some(&franked),
        "PLANT-FRANK-READ: a franked success did not read back: {read:?}"
    );
    let plain = SubmitMessageResponse::Accepted {
        accepted_timestamp: 7,
        frank: None,
    };
    assert_eq!(
        SubmitMessageResponse::decode(&plain.encode()).unwrap(),
        plain
    );
}

/// A frank cut short, or followed by bytes that are not part of it, is refused.
#[test]
fn a_frank_cut_short_or_followed_by_more_is_refused() {
    let bytes = SubmitMessageResponse::Accepted {
        accepted_timestamp: 7,
        frank: Some(frank()),
    }
    .encode();
    for cut in [bytes.len() - 1, 11 + 10, 11 + 33] {
        assert!(
            SubmitMessageResponse::decode(&bytes[..cut]).is_err(),
            "a frank cut at {cut} was read"
        );
    }
    let longer = [&bytes[..], b"x"].concat();
    assert!(matches!(
        SubmitMessageResponse::decode(&longer),
        Err(WireError::Trailing { .. })
    ));
}

/// The frank of an accepted answer is handed out as the bytes the hub sent, which encode the Frank read from them;
/// an answer with no frank, or a refusal, has none; an answer that does not decode is refused. Revert check: hand out
/// the presence tag with the frank, or a re-encoded copy of a frank that does not round-trip, and this fails.
#[test]
fn the_frank_of_an_answer_is_its_bytes_as_sent() {
    let bytes = SubmitMessageResponse::Accepted {
        accepted_timestamp: 7,
        frank: Some(frank()),
    }
    .encode();
    let mut want = Vec::new();
    frank().encode(&mut want).unwrap();
    assert_eq!(
        SubmitMessageResponse::frank_bytes(&bytes).unwrap(),
        Some(want.as_slice()),
        "PLANT-FRANK-BYTES"
    );
    assert_eq!(
        SubmitMessageResponse::frank_bytes(&bytes).unwrap(),
        Some(&bytes[bytes.len() - want.len()..])
    );
    let plain = SubmitMessageResponse::Accepted {
        accepted_timestamp: 7,
        frank: None,
    }
    .encode();
    assert_eq!(SubmitMessageResponse::frank_bytes(&plain).unwrap(), None);
    assert_eq!(
        SubmitMessageResponse::frank_bytes(&SubmitMessageResponse::NotAllowed.encode()).unwrap(),
        None
    );
    assert!(SubmitMessageResponse::frank_bytes(&bytes[..bytes.len() - 1]).is_err());
}
