//! The worker against a local provider: order, what each answer does to the row, the backoff, and a provider the
//! outbound gate refuses.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use super::*;
use crate::outbound::tests::{answer, loopback_allowed, resolver, server_with, Pki, Seen, PEER};
use crate::outbound::AddressPolicy;
use crate::peer_directory::{Directories, PeerBases};

const ROOM: &str = "mimi://hub.example/r/room";

fn hub() -> SharedProvider {
    Arc::new(Mutex::new(
        crate::Provider::in_memory("hub.example").unwrap(),
    ))
}

/// A provider at `PEER` serving a directory whose `notify` is on it, and answering each `notify` with the next of
/// `statuses` (the last one repeating).
async fn peer(
    pki: &Pki,
    statuses: Vec<(&'static str, &'static str)>,
) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    peer_listing(pki, &[("notify", "roomId")], statuses).await
}

/// [`peer`], with a directory listing each of `endpoints` (name, template variable) at `/v1/<name>/{<variable>}`, and
/// answering each post to any of them with the next of `statuses`.
async fn peer_listing(
    pki: &Pki,
    endpoints: &'static [(&'static str, &'static str)],
    statuses: Vec<(&'static str, &'static str)>,
) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    let port = Arc::new(Mutex::new(0u16));
    let count = Arc::new(Mutex::new(0usize));
    let port_for_server = port.clone();
    let (addr, seen) = server_with(pki, PEER, move |seen| {
        if seen
            .head
            .starts_with("GET /.well-known/mimi-protocol-directory ")
        {
            let port = *port_for_server.lock().unwrap();
            let listed: Vec<String> = endpoints
                .iter()
                .map(|(name, variable)| {
                    format!(r#""{name}": "https://{PEER}:{port}/v1/{name}/{{{variable}}}""#)
                })
                .collect();
            let body = format!("{{{}}}", listed.join(", "));
            return answer(
                "200 OK",
                "content-type: application/json\r\n",
                body.as_bytes(),
            );
        }
        let mut count = count.lock().unwrap();
        let (status, headers) = statuses[(*count).min(statuses.len() - 1)];
        *count += 1;
        answer(status, headers, b"")
    })
    .await;
    *port.lock().unwrap() = addr.port();
    (addr, seen)
}

fn worker(
    provider: SharedProvider,
    pki: &Pki,
    addr: SocketAddr,
    addresses: AddressPolicy,
) -> Arc<OutboxWorker> {
    let bases =
        PeerBases::parse(&format!(r#""{PEER}" = "https://{PEER}:{}""#, addr.port())).unwrap();
    OutboxWorker::new(
        provider,
        Arc::new(pki.client(addresses, None, resolver(PEER, &[addr]))),
        Arc::new(Directories::new(bases)),
        Arc::new(tokio::sync::Notify::new()),
    )
}

fn notified_bodies(seen: &Mutex<Vec<Seen>>) -> Vec<Vec<u8>> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|seen| seen.head.starts_with("POST "))
        .map(|seen| seen.body.clone())
        .collect()
}

/// The first due head: the outbox's, then the consent outbox's, as the worker takes them.
fn head(provider: &SharedProvider) -> Option<OutboxRow> {
    let provider = provider.lock().unwrap();
    let mut heads = provider.store.due_outbox_heads(u64::MAX, &[]).unwrap();
    heads.extend(provider.store.due_consent_heads(u64::MAX, &[]).unwrap());
    heads.into_iter().next()
}

/// The running worker delivers a room's queue in order, to the directory's `notify` with the room in the path, and a
/// delivered row leaves the outbox.
#[tokio::test]
async fn a_queue_is_delivered_in_order() {
    let pki = Pki::new();
    let (addr, seen) = peer(&pki, vec![("201 Created", "")]).await;
    let provider = hub();
    for body in [b"one", b"two"] {
        provider
            .lock()
            .unwrap()
            .store
            .enqueue_fanout(ROOM, PEER, body, 0)
            .unwrap();
    }
    let worker = worker(provider.clone(), &pki, addr, loopback_allowed());
    let task = worker.spawn();
    for _ in 0..100 {
        if head(&provider).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    task.abort();
    assert!(head(&provider).is_none(), "the queue was not delivered");
    assert_eq!(notified_bodies(&seen), [b"one".to_vec(), b"two".to_vec()]);
    let first = seen
        .lock()
        .unwrap()
        .iter()
        .find(|s| s.head.starts_with("POST "))
        .unwrap()
        .head
        .clone();
    assert!(
        first.starts_with("POST /v1/notify/mimi%3A%2F%2Fhub.example%2Fr%2Froom HTTP/1.1\r\n"),
        "{first}"
    );
}

/// A `503` keeps the head, counts the attempt and waits out `Retry-After`; the next attempt sends the same bytes and
/// is delivered, and only then is the row behind it due. Revert check: remove the row on any answer, and the `503`
/// loses it.
#[tokio::test]
async fn a_5xx_keeps_the_head_and_the_retry_sends_the_same_bytes() {
    let pki = Pki::new();
    let (addr, seen) = peer(
        &pki,
        vec![
            ("503 Service Unavailable", "retry-after: 120\r\n"),
            ("201 Created", ""),
        ],
    )
    .await;
    let provider = hub();
    provider
        .lock()
        .unwrap()
        .store
        .enqueue_fanout(ROOM, PEER, b"one", 0)
        .unwrap();
    provider
        .lock()
        .unwrap()
        .store
        .enqueue_fanout(ROOM, PEER, b"two", 0)
        .unwrap();
    let worker = worker(provider.clone(), &pki, addr, loopback_allowed());

    let row = head(&provider).unwrap();
    let attempt = worker.attempt(&row).await;
    assert_eq!(
        attempt,
        Attempt::Failed {
            why: "answered 503".into(),
            retry_after_ms: Some(120_000)
        }
    );
    worker.settle(&row, &attempt, 1_000);
    {
        let store = &provider.lock().unwrap().store;
        let waiting = store.due_outbox_heads(u64::MAX, &[]).unwrap();
        assert_eq!(
            waiting[0].id, row.id,
            "PLANT-OUTBOX-RETRY: the failed head left the queue"
        );
        assert_eq!(
            (waiting[0].attempts, waiting[0].next_attempt_ms),
            (1, 121_000)
        );
        assert!(
            store.due_outbox_heads(120_999, &[]).unwrap().is_empty(),
            "the row behind the head became due"
        );
    }

    let row = head(&provider).unwrap();
    assert_eq!(worker.attempt_and_settle(&row).await, Attempt::Delivered);
    assert_eq!(notified_bodies(&seen), [b"one".to_vec(), b"one".to_vec()]);
    assert_eq!(head(&provider).unwrap().body, b"two");
}

/// A `4xx` other than `408` and `429` drops the row, and the next is the head. Revert check: retry it, and the room's
/// queue is stuck on it.
#[tokio::test]
async fn a_4xx_drops_the_row() {
    let pki = Pki::new();
    let (addr, _) = peer(&pki, vec![("422 Unprocessable Content", "")]).await;
    let provider = hub();
    provider
        .lock()
        .unwrap()
        .store
        .enqueue_fanout(ROOM, PEER, b"one", 0)
        .unwrap();
    provider
        .lock()
        .unwrap()
        .store
        .enqueue_fanout(ROOM, PEER, b"two", 0)
        .unwrap();
    let worker = worker(provider.clone(), &pki, addr, loopback_allowed());
    let row = head(&provider).unwrap();
    assert_eq!(worker.attempt_and_settle(&row).await, Attempt::Refused(422));
    assert_eq!(
        head(&provider).unwrap().body,
        b"two",
        "PLANT-OUTBOX-DROP: a refused row stayed at the head"
    );
}

/// A provider the outbound gate refuses (here: on loopback, with no allowlist) is a failed attempt, kept and counted,
/// and nothing connects.
#[tokio::test]
async fn a_refused_destination_is_kept_and_retried() {
    let pki = Pki::new();
    let (addr, seen) = peer(&pki, vec![("201 Created", "")]).await;
    let provider = hub();
    provider
        .lock()
        .unwrap()
        .store
        .enqueue_fanout(ROOM, PEER, b"one", 0)
        .unwrap();
    let worker = worker(provider.clone(), &pki, addr, AddressPolicy::default());
    let row = head(&provider).unwrap();
    let attempt = worker.attempt_and_settle(&row).await;
    assert!(
        matches!(&attempt, Attempt::Failed { why, .. } if why.contains("loopback")),
        "{attempt:?}"
    );
    let row = head(&provider).unwrap();
    assert_eq!(row.attempts, 1);
    assert!(seen.lock().unwrap().is_empty());
    let queues = provider.lock().unwrap().store.outbox_queues().unwrap();
    assert!(queues[0]
        .head_last_outcome
        .as_deref()
        .unwrap()
        .contains("loopback"));
}

#[test]
fn the_backoff_doubles_to_five_minutes_and_retry_after_only_lengthens_it() {
    assert_eq!(retry_delay_ms(0, None), 1_000);
    assert_eq!(retry_delay_ms(1, None), 2_000);
    assert_eq!(retry_delay_ms(8, None), 256_000);
    assert_eq!(retry_delay_ms(9, None), MAX_BACKOFF_MS);
    assert_eq!(retry_delay_ms(60, None), MAX_BACKOFF_MS);
    assert_eq!(retry_delay_ms(3, Some(10)), 8_000);
    assert_eq!(retry_delay_ms(0, Some(120_000)), 120_000);
    assert_eq!(retry_delay_ms(0, Some(u64::MAX)), MAX_RETRY_AFTER_MS);
}

#[test]
fn retry_after_is_seconds_or_a_date() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    assert_eq!(retry_after_ms("120", now), Some(120_000));
    let later = httpdate::fmt_http_date(now + Duration::from_secs(90));
    assert_eq!(retry_after_ms(&later, now), Some(90_000));
    let earlier = httpdate::fmt_http_date(now - Duration::from_secs(90));
    assert_eq!(retry_after_ms(&earlier, now), Some(0));
    assert_eq!(retry_after_ms("soon", now), None);
    assert!(refused_for_good(400) && refused_for_good(404) && refused_for_good(422));
    assert!(
        !refused_for_good(408)
            && !refused_for_good(429)
            && !refused_for_good(503)
            && !refused_for_good(302)
    );
}

const CONSENT_AND_NOTIFY: &[(&str, &str)] =
    &[("notify", "roomId"), ("updateConsent", "requesterDomain")];

/// A consent row goes to the directory's `updateConsent` with the provider's domain in the path, and the `202` a consent
/// route answers delivers it; the same `202` to a fan-out is not a delivery, since `notify` answers `201`. Revert
/// check: deliver consent rows only on `201`, and the `202` is retried forever.
#[tokio::test]
async fn a_202_delivers_a_consent_row_but_not_a_fan_out() {
    let pki = Pki::new();
    let (addr, seen) = peer_listing(&pki, CONSENT_AND_NOTIFY, vec![("202 Accepted", "")]).await;
    let provider = hub();
    provider
        .lock()
        .unwrap()
        .store
        .enqueue_consent("updateConsent", "requesterDomain", PEER, PEER, b"entry", 0)
        .unwrap();
    let worker = worker(provider.clone(), &pki, addr, loopback_allowed());
    let row = head(&provider).unwrap();
    assert_eq!(
        worker.attempt_and_settle(&row).await,
        Attempt::Delivered,
        "PLANT-OUTBOX-CONSENT-202: a consent route's 202 did not deliver the row"
    );
    assert!(head(&provider).is_none());
    let post = seen
        .lock()
        .unwrap()
        .iter()
        .find(|s| s.head.starts_with("POST "))
        .unwrap()
        .clone();
    assert!(
        post.head
            .starts_with(&format!("POST /v1/updateConsent/{PEER} HTTP/1.1\r\n")),
        "{}",
        post.head
    );
    assert_eq!(post.body, b"entry");

    provider
        .lock()
        .unwrap()
        .store
        .enqueue_fanout(ROOM, PEER, b"one", 0)
        .unwrap();
    let row = head(&provider).unwrap();
    assert_eq!(
        worker.attempt_and_settle(&row).await,
        Attempt::Failed {
            why: "answered 202".into(),
            retry_after_ms: None
        },
        "a notify's 202 is not its 201"
    );
    assert_eq!(head(&provider).unwrap().attempts, 1);
}

/// A provider whose directory lists no `updateConsent` does not take one: the row is dropped at once, nothing is posted,
/// and the queue behind it moves on. Revert check: treat the missing endpoint as a failed attempt, and the row is kept
/// and retried for ever.
#[tokio::test]
async fn a_directory_without_the_endpoint_drops_the_row() {
    let pki = Pki::new();
    let (addr, seen) = peer(&pki, vec![("202 Accepted", "")]).await;
    let provider = hub();
    for body in [b"one", b"two"] {
        provider
            .lock()
            .unwrap()
            .store
            .enqueue_consent("updateConsent", "requesterDomain", PEER, PEER, body, 0)
            .unwrap();
    }
    let worker = worker(provider.clone(), &pki, addr, loopback_allowed());
    let row = head(&provider).unwrap();
    assert_eq!(
        worker.attempt_and_settle(&row).await,
        Attempt::NoEndpoint("updateConsent".into()),
        "PLANT-OUTBOX-NO-ENDPOINT: a directory without the endpoint was not final"
    );
    assert_eq!(
        head(&provider).map(|row| row.body),
        Some(b"two".to_vec()),
        "a row for an endpoint the directory does not list was kept"
    );
    assert!(notified_bodies(&seen).is_empty(), "nothing is posted");
}

#[test]
fn notify_is_delivered_on_201_and_a_consent_route_on_any_2xx() {
    assert!(delivered("notify", 201));
    assert!(!delivered("notify", 200) && !delivered("notify", 202));
    for endpoint in ["updateConsent", "requestConsent"] {
        assert!(delivered(endpoint, 200) && delivered(endpoint, 201) && delivered(endpoint, 202));
        assert!(!delivered(endpoint, 302) && !delivered(endpoint, 503));
    }
}

/// A Commit a provider refuses for good, or lists no endpoint for, leaves the outbox and is said to the room's
/// participants here. Revert check: only take the row out (PLANT-OUTBOX-DROPS-SILENTLY).
#[tokio::test]
async fn a_commit_dropped_for_good_is_said_to_the_room() {
    const BOB: &str = "mimi://hub.example/u/bob";
    let pki = Pki::new();
    let (addr, _) = peer(&pki, vec![("422 Unprocessable Content", "")]).await;
    let alice = crate::mls_fixtures::Member::new("mimi://hub.example/u/alice");
    let mut group = alice.create_group(ROOM.as_bytes());
    let carols = crate::mls_fixtures::Member::new("mimi://c.example/u/carol").key_package();
    let (commit, _, _) = group
        .add_members(&alice.provider, &alice.signer, &[carols])
        .unwrap();
    let commit = openmls::prelude::tls_codec::Serialize::tls_serialize_detached(&commit).unwrap();
    let body = mimi_core::protocol_wire::FanoutMessage::commit(1, &commit)
        .encode()
        .unwrap();
    for ending in [
        Attempt::Refused(422),
        Attempt::NoEndpoint("notify".to_owned()),
    ] {
        let provider = hub();
        {
            let hub = provider.lock().unwrap();
            hub.add_participant(ROOM, BOB, 1).unwrap();
            hub.store.enqueue_fanout(ROOM, PEER, &body, 0).unwrap();
        }
        let worker = worker(provider.clone(), &pki, addr, loopback_allowed());
        worker.settle(&head(&provider).unwrap(), &ending, 5_000);
        assert!(head(&provider).is_none(), "{ending:?}: the row is gone");
        let hub = provider.lock().unwrap();
        let (marks, _) = hub.lane_missed_elsewhere(BOB, 0, 10).unwrap();
        assert_eq!(marks.len(), 1, "{ending:?}: PLANT-OUTBOX-DROPS-SILENTLY");
        assert_eq!(marks[0].missed.provider, PEER);
        assert!(marks[0].missed.missed.commits.is_some());
        assert_eq!(marks[0].received_at, 5);
    }
}
