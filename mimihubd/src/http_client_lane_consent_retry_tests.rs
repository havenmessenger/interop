//! What the lane does when the requester's provider does not take a consent decision at once: a failure a retry can fix
//! is queued in the outbox, and a refusal or a directory without the endpoint is final.

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;

use super::client_lane_tests::{call, lane_reaching, signed, Lane};
use crate::client_lane_rooms::LaneRoomProfile;
use crate::outbound::tests::{answer, loopback_allowed, resolver, server_with, Pki, Seen, PEER};
use crate::peer_directory::{Directories, PeerAccess, PeerBases};
use crate::store::OutboxRow;

const ALICE: &str = "mimi://havenmessenger.com/u/alice";
/// A user of the peer, whom Alice grants.
const PAT: &str = "mimi://peer.example/u/pat";

/// A peer at `PEER` whose directory lists `updateConsent` when `lists_update` says so, answering every consent post
/// with `status`; and the lane of a hub that reaches it.
async fn lane_and_peer(
    test: &str,
    lists_update: bool,
    status: &'static str,
) -> (Lane, Arc<Mutex<Vec<Seen>>>) {
    let pki = Pki::new();
    let port = Arc::new(Mutex::new(0u16));
    let port_in = port.clone();
    let (addr, seen) = server_with(&pki, PEER, move |seen| {
        let port = *port_in.lock().unwrap();
        if seen
            .head
            .starts_with("GET /.well-known/mimi-protocol-directory ")
        {
            let update = if lists_update {
                format!(r#", "updateConsent": "https://{PEER}:{port}/v1/updateConsent/{{requesterDomain}}""#)
            } else {
                String::new()
            };
            let body = format!(
                r#"{{"requestConsent": "https://{PEER}:{port}/v1/requestConsent/{{targetDomain}}"{update}}}"#
            );
            return answer("200 OK", "", body.as_bytes());
        }
        answer(status, "", b"")
    })
    .await;
    *port.lock().unwrap() = addr.port();
    let access = PeerAccess {
        client: Arc::new(pki.client(loopback_allowed(), None, resolver(PEER, &[addr]))),
        directories: Arc::new(Directories::new(
            PeerBases::parse(&format!(r#""{PEER}" = "https://{PEER}:{}""#, addr.port())).unwrap(),
        )),
    };
    let lane = lane_reaching(
        test,
        "havenmessenger.com",
        LaneRoomProfile::neutral(),
        Some(Arc::new(access)),
    );
    (lane, seen)
}

/// Alice grants Pat through her lane; the lane's answer's `notified`.
async fn grant(l: &Lane) -> serde_json::Value {
    let body = format!(r#"{{"requester":"{PAT}","decision":"grant"}}"#);
    let (status, answer) = call(&l.router, signed(&l.key, "consent", ALICE, &body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    answer["notified"].clone()
}

/// The consent outbox's due heads; the fan-out outbox must stay empty.
fn queued(l: &Lane) -> Vec<OutboxRow> {
    let provider = l.provider.lock().unwrap();
    assert!(
        provider
            .store
            .due_outbox_heads(u64::MAX, &[])
            .unwrap()
            .is_empty(),
        "a consent message reached the fan-out outbox"
    );
    provider.store.due_consent_heads(u64::MAX, &[]).unwrap()
}

fn posts(seen: &Mutex<Vec<Seen>>) -> Vec<Seen> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|seen| seen.head.starts_with("POST "))
        .cloned()
        .collect()
}

/// A `503`, a `408` and a `429` are failures a retry can fix: the lane says the peer did not take the grant, and queues
/// the same bytes it posted in the outbox for the peer's `updateConsent`. Revert check: send once and drop it, as the
/// lane did, and nothing is queued.
#[tokio::test]
async fn a_grant_the_peer_could_not_take_is_queued_for_retry() {
    for (test, status) in [
        ("consent-retry-503", "503 Service Unavailable"),
        ("consent-retry-408", "408 Request Timeout"),
        ("consent-retry-429", "429 Too Many Requests"),
    ] {
        let (l, seen) = lane_and_peer(test, true, status).await;
        assert_eq!(grant(&l).await, false, "{status}");
        let rows = queued(&l);
        assert_eq!(
            rows.len(),
            1,
            "PLANT-LANE-CONSENT-QUEUED: a grant answered {status} was not queued"
        );
        assert_eq!(
            (
                rows[0].endpoint(),
                rows[0].variable(),
                rows[0].room_uri.as_str(),
                rows[0].domain.as_str()
            ),
            ("updateConsent", "requesterDomain", PEER, PEER)
        );
        let posted = posts(&seen);
        assert_eq!(posted.len(), 1, "{status}");
        assert_eq!(
            rows[0].body, posted[0].body,
            "the retry sends the same bytes"
        );
    }
}

/// A peer that refuses the grant (`403`) refused it for good, and a peer whose directory lists no `updateConsent` does
/// not take one: either way the lane says it was not taken and queues nothing. Revert check: queue whatever the first
/// attempt did not deliver, and both are queued.
#[tokio::test]
async fn a_refused_grant_or_a_missing_endpoint_is_final() {
    let (l, seen) = lane_and_peer("consent-final-403", true, "403 Forbidden").await;
    assert_eq!(grant(&l).await, false);
    assert!(
        queued(&l).is_empty(),
        "PLANT-LANE-CONSENT-FINAL: a grant the peer refused was queued"
    );
    assert_eq!(posts(&seen).len(), 1);

    let (l, seen) = lane_and_peer("consent-final-no-endpoint", false, "202 Accepted").await;
    assert_eq!(grant(&l).await, false);
    assert!(
        queued(&l).is_empty(),
        "PLANT-LANE-CONSENT-NO-ENDPOINT: a grant for a provider that lists no updateConsent was queued"
    );
    assert!(posts(&seen).is_empty(), "nothing is posted");
}

/// A peer that takes the grant leaves nothing in the outbox.
#[tokio::test]
async fn a_grant_the_peer_took_is_not_queued() {
    let (l, _) = lane_and_peer("consent-taken", true, "202 Accepted").await;
    assert_eq!(grant(&l).await, true);
    assert!(queued(&l).is_empty());
}
