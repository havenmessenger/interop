//! The bodies as the lane writes and reads them.

use super::*;

/// An event batch as the hub documents it reads, and writes back the same.
#[test]
fn an_event_batch_reads_and_writes_as_documented() {
    let json = r#"{"events":[{"seq":41,"kind":"welcome","user":"mimi://example.com/u/bob","room":"mimi://example.com/r/1f","bytes":"AAEA","received_at":1767225600},{"seq":42,"kind":"consent","user":"mimi://example.com/u/bob","consent":{"requester":"mimi://other.example/u/c","target":"mimi://example.com/u/bob","state":"requested"},"received_at":1767225601}],"more":false}"#;
    let batch: EventBatch = serde_json::from_str(json).unwrap();
    assert_eq!(batch.events[0].kind, EventKind::Welcome);
    assert_eq!(batch.events[0].mls_bytes(), Some(vec![0, 1, 0]));
    assert_eq!(batch.events[1].consent.as_ref().unwrap().state, "requested");
    assert_eq!(serde_json::to_string(&batch).unwrap(), json);
}

/// An event of a kind this version does not know reads as `Unrecognised`, with the rest of the event, and the batch
/// it comes in still reads: a newer hub's kind is handed on, never dropped or read as another kind.
#[test]
fn an_unknown_event_kind_reads_as_unrecognised_and_keeps_the_batch() {
    let json = r#"{"events":[{"seq":7,"kind":"welcome","user":"mimi://example.com/u/bob","received_at":1},{"seq":8,"kind":"roomnotice","user":"mimi://example.com/u/bob","room":"mimi://example.com/r/1f","bytes":"AAEA","received_at":2}],"more":false}"#;
    let batch: EventBatch =
        serde_json::from_str(json).expect("PLANT-EVENTKIND-OTHER: the batch reads");
    assert_eq!(batch.events.len(), 2);
    assert_eq!(batch.events[0].kind, EventKind::Welcome);
    assert_eq!(batch.events[1].kind, EventKind::Unrecognised);
    assert_eq!(
        batch.events[1].room.as_deref(),
        Some("mimi://example.com/r/1f")
    );
    assert_eq!(batch.events[1].mls_bytes(), Some(vec![0, 1, 0]));
}

/// A request refuses a field it does not know; an answer takes one, so a newer hub does not break an older client.
#[test]
fn requests_are_strict_and_answers_are_not() {
    assert!(serde_json::from_str::<AckRequest>(r#"{"up_to_seq":1,"extra":true}"#).is_err());
    assert_eq!(
        serde_json::from_str::<FetchRequest>("{}").unwrap(),
        FetchRequest {
            after_seq: 0,
            limit: FetchRequest::MAX_LIMIT
        }
    );
    let info: Info = serde_json::from_str(
        r#"{"lane_version":1,"delivery":"events","push":false,"stream":{"last_seq":2,"acked_through":0},"later":1}"#,
    )
    .unwrap();
    assert_eq!(info.delivery, Delivery::Events);
    assert_eq!(info.stream.unwrap().last_seq, 2);
}

/// Each consent and keyMaterial body of the client lane, as the hub writes it and reads it: one fixture per body,
/// written back byte for byte, so the library and the hub cannot disagree on a field's name or form.
#[test]
fn the_consent_and_key_material_bodies_read_and_write_as_the_hub_does() {
    fn round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
        let read: T = serde_json::from_str(json)
            .unwrap_or_else(|error| panic!("PLANT-LANE-BODY: {json} does not read: {error}"));
        assert_eq!(
            serde_json::to_string(&read).unwrap(),
            json,
            "PLANT-LANE-BODY: {json} is written back differently"
        );
    }
    round_trip::<KeyMaterialLaneRequest>(r#"{"request":"AAEC"}"#);
    round_trip::<KeyMaterialLaneAnswer>(r#"{"response":"AAEC"}"#);
    round_trip::<DecideConsentRequest>(
        r#"{"requester":"mimi://other.example/u/c","room":"mimi://example.com/r/1f","decision":"grant"}"#,
    );
    round_trip::<DecideConsentRequest>(r#"{"provider":"other.example","decision":"revoke"}"#);
    round_trip::<Notified>(r#"{"notified":true}"#);
    round_trip::<RequestConsentRequest>(
        r#"{"target":"mimi://other.example/u/c","room":"mimi://example.com/r/1f","cancel":false}"#,
    );
    round_trip::<Delivered>(r#"{"delivered":false}"#);
    round_trip::<ConsentRequestsQuery>(r#"{"after":41,"limit":10}"#);
    round_trip::<ConsentRequests>(
        r#"{"requests":[{"seq":42,"requester":"mimi://other.example/u/c","room":"mimi://example.com/r/1f","at":1767225600},{"seq":43,"requester":"mimi://other.example/u/d","at":1767225601}]}"#,
    );
    round_trip::<EmptyRequest>("{}");
    round_trip::<ConsentGrants>(
        r#"{"grants":[{"target":"mimi://other.example/u/c","at":1767225600}]}"#,
    );
    round_trip::<OptedOut>(r#"{"count":3,"cleared":2}"#);
}

/// What the hub takes without its optional fields still reads, with the hub's defaults; a field the hub does not know
/// is refused.
#[test]
fn the_consent_bodies_take_their_short_forms_and_refuse_unknown_fields() {
    let ask: RequestConsentRequest =
        serde_json::from_str(r#"{"target":"mimi://other.example/u/c"}"#).unwrap();
    assert_eq!((ask.room, ask.cancel), (None, false));
    let page: ConsentRequestsQuery = serde_json::from_str("{}").unwrap();
    assert_eq!(
        (page.after, page.limit),
        (0, ConsentRequestsQuery::MAX_LIMIT)
    );
    let decide: DecideConsentRequest =
        serde_json::from_str(r#"{"requester":"mimi://other.example/u/c","decision":"grant"}"#)
            .unwrap();
    assert_eq!((decide.provider, decide.room), (None, None));
    for unknown in [
        r#"{"target":"mimi://other.example/u/c","why":"x"}"#,
        r#"{"targetUser":"mimi://other.example/u/c"}"#,
    ] {
        assert!(
            serde_json::from_str::<RequestConsentRequest>(unknown).is_err(),
            "{unknown}"
        );
    }
    assert!(serde_json::from_str::<EmptyRequest>(r#"{"x":1}"#).is_err());
    assert!(serde_json::from_str::<KeyMaterialLaneRequest>(r#"{"req":"AAEC"}"#).is_err());
}
