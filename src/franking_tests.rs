use super::*;
use openmls::prelude::BasicCredential;

/// An MLSMessage carrying a PrivateMessage of application content whose authenticated data is `aad`: protocol version
/// mls10, wire format `mls_private_message`, then the PrivateMessage's fields with placeholder ciphertexts.
fn private_message(aad: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, 0x01, 0x00, 0x02];
    VLBytes::new(b"group".to_vec())
        .tls_serialize(&mut out)
        .unwrap();
    out.extend_from_slice(&7u64.to_be_bytes());
    out.push(1); // application
    VLBytes::new(aad.to_vec()).tls_serialize(&mut out).unwrap();
    VLBytes::new(vec![0xaa; 16])
        .tls_serialize(&mut out)
        .unwrap();
    VLBytes::new(vec![0xbb; 32])
        .tls_serialize(&mut out)
        .unwrap();
    out
}

/// A Safe AAD holding `items`, in the order given, followed by `tail`.
fn safe_aad(items: &[(u16, &[u8])], tail: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for (component, data) in items {
        body.extend_from_slice(&component.to_be_bytes());
        VLBytes::new(data.to_vec())
            .tls_serialize(&mut body)
            .unwrap();
    }
    let mut out = Vec::new();
    VLBytes::new(body).tls_serialize(&mut out).unwrap();
    out.extend_from_slice(tail);
    out
}

#[test]
fn the_tag_is_read_from_the_safe_aad_in_the_clear() {
    let tag = [0x5a; 32];
    let aad = safe_aad(
        &[(0x0003, b"other"), (FRANK_AAD, &tag), (0x0030, b"later")],
        b"app",
    );
    assert_eq!(franking_tag(&private_message(&aad)), Ok(Some(tag)));
}

#[test]
fn a_safe_aad_without_frank_aad_has_no_tag() {
    let aad = safe_aad(&[(0x0003, b"other")], b"");
    assert_eq!(franking_tag(&private_message(&aad)), Ok(None));
    assert_eq!(
        franking_tag(&private_message(&safe_aad(&[], b""))),
        Ok(None)
    );
}

#[test]
fn a_tag_of_another_length_is_refused() {
    let aad = safe_aad(&[(FRANK_AAD, &[1; 31])], b"");
    assert_eq!(
        franking_tag(&private_message(&aad)),
        Err(TagError::WrongLength(31))
    );
}

#[test]
fn items_out_of_order_are_refused() {
    let aad = safe_aad(&[(FRANK_AAD, &[1; 32]), (0x0003, b"x")], b"");
    assert!(matches!(
        franking_tag(&private_message(&aad)),
        Err(TagError::SafeAad(_))
    ));
    let repeated = safe_aad(&[(FRANK_AAD, &[1; 32]), (FRANK_AAD, &[2; 32])], b"");
    assert!(matches!(
        franking_tag(&private_message(&repeated)),
        Err(TagError::SafeAad(_))
    ));
}

#[test]
fn authenticated_data_that_is_no_safe_aad_is_refused() {
    // A length that runs past the authenticated data.
    assert!(matches!(
        franking_tag(&private_message(&[0x10, 0x00])),
        Err(TagError::SafeAad(_))
    ));
    assert!(matches!(
        franking_tag(&private_message(&[])),
        Err(TagError::SafeAad(_))
    ));
}

#[test]
fn only_a_private_message_carries_a_tag() {
    assert_eq!(franking_tag(b"not mls"), Err(TagError::NotPrivateMessage));
    // A PublicMessage's wire format, with the rest of a PrivateMessage after it.
    let mut public = private_message(&safe_aad(&[(FRANK_AAD, &[1; 32])], b""));
    public[3] = 0x01;
    assert_eq!(franking_tag(&public), Err(TagError::NotPrivateMessage));
}

#[test]
fn the_context_and_tbs_encode_as_the_draft_lays_them_out() {
    let context = server_franking_context(
        "mimi://b.example/u/alice",
        "mimi://hub.example/r/x",
        0x0102030405060708,
    )
    .unwrap();
    let mut want = vec![24];
    want.extend_from_slice(b"mimi://b.example/u/alice");
    want.push(22);
    want.extend_from_slice(b"mimi://hub.example/r/x");
    want.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(context, want);

    let tbs = franking_integrity_tbs(&[9; 32], 0x0001, &context);
    assert_eq!(&tbs[..32], &[9; 32]);
    assert_eq!(&tbs[32..34], &[0x00, 0x01]);
    assert_eq!(&tbs[34..], context.as_slice());
}

#[test]
fn franking_agent_data_round_trips() {
    let agent = FrankingAgentData {
        franking_signature_key: VLBytes::new(vec![7; 32]),
        credential: BasicCredential::new(b"mimi://hub.example".to_vec()).into(),
    };
    let bytes = agent.encode().unwrap();
    assert_eq!(FrankingAgentData::decode(&bytes).unwrap(), agent);
    assert!(FrankingAgentData::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
}
