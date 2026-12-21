//! A consent message for another provider: it always ends, a caller that leaves changes nothing about it, it keeps its
//! place behind an earlier one, and the user it was sent for hears how it ended.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::outbound::tests::{answer, loopback_allowed, resolver, server_with, Pki, Seen, PEER};
use crate::peer_directory::{Directories, PeerBases};
use crate::store::EventRow;

const ALICE: &str = "mimi://hub.example/u/alice";
/// The user of the peer Alice asks.
const PAT: &str = "mimi://peer.example/u/pat";
const LAPSES_MS: u64 = 30 * DAY_MS;

fn hub() -> SharedProvider {
    Arc::new(Mutex::new(
        crate::Provider::in_memory("hub.example")
            .unwrap()
            .with_event_delivery(),
    ))
}

/// A peer whose directory answers `directory` and whose consent routes answer `consent`, each after `delay`.
async fn peer(
    directory: &'static str,
    consent: &'static str,
    delay: Duration,
) -> (PeerAccess, Arc<Mutex<Vec<Seen>>>) {
    let pki = Pki::new();
    let port = Arc::new(Mutex::new(0u16));
    let port_in = port.clone();
    let (addr, seen) = server_with(&pki, PEER, move |seen| {
        if seen.head.starts_with("GET ") {
            let port = *port_in.lock().unwrap();
            let body = format!(
                r#"{{"requestConsent": "https://{PEER}:{port}/v1/requestConsent/{{targetDomain}}",
                    "updateConsent": "https://{PEER}:{port}/v1/updateConsent/{{requesterDomain}}"}}"#
            );
            return answer(directory, "", body.as_bytes());
        }
        std::thread::sleep(delay);
        answer(consent, "", b"")
    })
    .await;
    *port.lock().unwrap() = addr.port();
    let access = PeerAccess {
        client: Arc::new(pki.client(loopback_allowed(), None, resolver(PEER, &[addr]))),
        directories: Arc::new(Directories::new(
            PeerBases::parse(&format!(r#""{PEER}" = "https://{PEER}:{}""#, addr.port())).unwrap(),
        )),
    };
    (access, seen)
}

/// Alice's request to Pat, or the cancel of it.
fn message(provider: &SharedProvider, cancel: bool) -> ConsentMessage {
    lock(provider)
        .lane_request_consent(ALICE, PAT, None, cancel, 0)
        .unwrap()
        .unwrap()
        .expect("a message for another provider")
}

/// Alice's yes or no to Pat, as the updateConsent for Pat's provider when there is one to send.
fn decision(provider: &SharedProvider, grant: bool) -> Option<ConsentMessage> {
    let requester = crate::client_lane_consent::ConsentRequester::User(PAT.into());
    lock(provider)
        .lane_decide_consent(ALICE, &requester, None, grant, 1)
        .unwrap()
        .unwrap()
}

fn worker(provider: &SharedProvider, access: &PeerAccess) -> Arc<OutboxWorker> {
    OutboxWorker::new(
        provider.clone(),
        access.client.clone(),
        access.directories.clone(),
        Arc::new(Notify::new()),
    )
}

/// The head of the consent queue, due or not.
fn head(provider: &SharedProvider) -> Option<OutboxRow> {
    let hub = lock(provider);
    let heads = hub.store.due_consent_heads(u64::MAX, &[]).unwrap();
    heads.into_iter().next()
}

fn events(provider: &SharedProvider) -> Vec<EventRow> {
    lock(provider)
        .store
        .fetch_events(0, 100, usize::MAX)
        .unwrap()
        .0
}

/// What the only event says, after checking it is for Alice and names the request it is about.
fn said(provider: &SharedProvider) -> (String, Option<String>, Option<String>) {
    let events = events(provider);
    assert_eq!(events.len(), 1, "PLANT-CONSENT-TOLD: {events:?}");
    assert_eq!(events[0].user, ALICE);
    let change = events[0].consent.clone().expect("a consent change");
    assert_eq!(
        (change.requester.as_str(), change.target.as_str()),
        (ALICE, PAT)
    );
    (change.state, change.message, change.reason)
}

fn posts(seen: &Mutex<Vec<Seen>>) -> Vec<Vec<u8>> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|seen| seen.head.starts_with("POST "))
        .map(|seen| seen.body.clone())
        .collect()
}

fn failed(why: &str) -> Attempt {
    Attempt::Failed {
        why: why.into(),
        retry_after_ms: None,
    }
}

/// An address with no provider behind it is said to the caller, and nothing is kept: no retry, and no event beside the
/// answer. Revert check: leave a missing directory to the retries, and the request is queued.
#[tokio::test]
async fn a_request_to_no_provider_is_said_at_once() {
    for status in ["404 Not Found", "410 Gone"] {
        let provider = hub();
        let (access, seen) = peer(status, "202 Accepted", Duration::ZERO).await;
        let request = message(&provider, false);
        assert_eq!(
            send(&provider, &access, &request).await.unwrap(),
            Some(reason::NO_PROVIDER),
            "PLANT-CONSENT-NO-PROVIDER: {status}"
        );
        assert!(head(&provider).is_none(), "{status}: it is still queued");
        assert!(events(&provider).is_empty(), "{status}");
        assert!(posts(&seen).is_empty(), "{status}");
    }
}

/// A grant, a revoke or a cancel goes to a provider that has asked or was asked: a directory missing for a moment there
/// does not end it, and the next attempt delivers it. Revert check: end every message at the caller's own 404, and a yes
/// is lost for good while its asker waits.
#[tokio::test]
async fn a_directory_missing_for_a_moment_does_not_end_an_answer_or_a_cancel() {
    for what in ["grant", "revoke", "cancel"] {
        let provider = hub();
        lock(&provider).policy.consent_revoke_notifies = true;
        let sent = match what {
            "grant" => decision(&provider, true).unwrap(),
            "revoke" => decision(&provider, false).unwrap(),
            _ => message(&provider, true),
        };
        let (away, _) = peer("404 Not Found", "202 Accepted", Duration::ZERO).await;
        assert_eq!(
            send(&provider, &away, &sent).await.unwrap(),
            Some(reason::QUEUED),
            "PLANT-CONSENT-ANSWER-KEPT: a {what} ended at one missing directory"
        );
        let row = head(&provider).expect("it waits for the next attempt");
        let (back, seen) = peer("200 OK", "202 Accepted", Duration::ZERO).await;
        assert_eq!(
            worker(&provider, &back).attempt_and_settle(&row).await,
            Attempt::Delivered
        );
        assert_eq!(posts(&seen), [sent.body], "{what}");
        let told = events(&provider)
            .pop()
            .and_then(|event| event.consent)
            .unwrap();
        assert_eq!(
            (told.state.as_str(), told.message.as_deref()),
            ("delivered", Some(what))
        );
    }
}

/// A yes that has not left yet goes when its user says no, so the asker is not told yes after the answer became no. When
/// the no is told, both stay in their order instead. Revert check: leave the grant in the queue, and it is delivered after
/// the no.
#[test]
fn a_grant_taken_back_before_it_went_does_not_go() {
    for told in [false, true] {
        let provider = hub();
        lock(&provider).policy.consent_revoke_notifies = told;
        let queue = |message: ConsentMessage| {
            lock(&provider).queue_consent_message(&message).unwrap();
        };
        queue(message(&provider, false));
        queue(decision(&provider, true).unwrap());
        let revoke = decision(&provider, false);
        assert_eq!(revoke.is_some(), told);
        if let Some(revoke) = revoke {
            queue(revoke);
        }
        let mut left = Vec::new();
        while let Some(row) = head(&provider) {
            left.push(ConsentOperation::try_from(row.body[0]).unwrap());
            lock(&provider)
                .store
                .remove_consent_outbox_row(row.id)
                .unwrap();
        }
        let expected = if told {
            vec![
                ConsentOperation::Request,
                ConsentOperation::Grant,
                ConsentOperation::Revoke,
            ]
        } else {
            vec![ConsentOperation::Request]
        };
        assert_eq!(left, expected, "PLANT-CONSENT-GRANT-WITHDRAWN: told {told}");
    }
}

/// A message that waited ends too: after a day at an address with no provider, and after `consent_request_days` at one
/// that does not answer. The user hears which. Revert check: retry as a fan-out is retried, and the row never leaves.
#[tokio::test]
async fn a_waiting_message_ends_by_age_and_its_user_is_told() {
    for (attempt, last_wait, why) in [
        (
            Attempt::NoProvider(404),
            NO_PROVIDER_AFTER_MS,
            reason::NO_PROVIDER,
        ),
        (failed("answered 503"), LAPSES_MS, reason::NO_ANSWER),
    ] {
        let provider = hub();
        let (access, _) = peer("200 OK", "202 Accepted", Duration::ZERO).await;
        let request = message(&provider, false);
        lock(&provider)
            .store
            .enqueue_consent(
                request.endpoint,
                request.variable,
                PEER,
                PEER,
                &request.body,
                0,
            )
            .unwrap();
        let worker = worker(&provider, &access);
        let row = head(&provider).unwrap();
        worker.settle(&row, &attempt, last_wait - 1);
        assert!(head(&provider).is_some(), "{why}: given up too early");
        assert!(events(&provider).is_empty(), "{why}");
        worker.settle(&row, &attempt, last_wait);
        assert!(
            head(&provider).is_none(),
            "PLANT-CONSENT-ENDS: {why}: the message is retried for good"
        );
        assert_eq!(
            said(&provider),
            (
                "undelivered".into(),
                Some("request".into()),
                Some(why.into())
            )
        );
    }
}

/// A message older than a day is attempted once an hour; a younger one at the outbox's own pace, and a longer wait the
/// peer asked for stays.
#[test]
fn an_old_message_waits_an_hour_between_attempts() {
    let row = OutboxRow {
        id: 1,
        room_uri: PEER.into(),
        domain: PEER.into(),
        body: Vec::new(),
        attempts: 9,
        next_attempt_ms: 0,
        enqueued_at_ms: 0,
        kind: crate::store::OutboxKind::Consent {
            endpoint: "requestConsent".into(),
            variable: "targetDomain".into(),
        },
    };
    assert_eq!(wait_ms(&row, SLOW_AFTER_MS - 1, 300_000), 300_000);
    assert_eq!(wait_ms(&row, SLOW_AFTER_MS, 300_000), SLOW_BACKOFF_MS);
    assert_eq!(wait_ms(&row, SLOW_AFTER_MS, 7_200_000), 7_200_000);
}

/// A caller that goes away while its provider is being asked loses nothing: the message is sent once, and the user is
/// told by an event, since no answer was heard. Revert check: attempt it inside the caller's own future, and it is
/// lost with the caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_leaves_does_not_take_the_message_with_it() {
    let provider = hub();
    let (access, seen) = peer("200 OK", "202 Accepted", Duration::from_millis(500)).await;
    let request = message(&provider, false);
    let left = tokio::time::timeout(
        Duration::from_millis(150),
        send(&provider, &access, &request),
    )
    .await;
    assert!(left.is_err(), "the peer answered before the caller left");
    assert!(
        head(&provider).is_some(),
        "PLANT-CONSENT-QUEUED-FIRST: nothing holds the message while it is sent"
    );
    for _ in 0..100 {
        if head(&provider).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        head(&provider).is_none(),
        "PLANT-CONSENT-CALLER-LEFT: the message ended with its caller"
    );
    assert_eq!(posts(&seen), [request.body]);
    assert_eq!(
        said(&provider),
        ("delivered".into(), Some("request".into()), None)
    );
}

/// The hub stopped between queueing a message and its caller's attempt: the worker takes the message once the hold is
/// over, and not before, when the caller may still be at it.
#[test]
fn a_message_held_for_its_caller_is_the_workers_afterwards() {
    let provider = hub();
    let request = message(&provider, false);
    let hub = lock(&provider);
    let row = hub
        .store
        .enqueue_consent_to_try(
            request.endpoint,
            request.variable,
            PEER,
            PEER,
            &request.body,
            1_000,
            1_000 + HELD_FOR_CALLER_MS,
        )
        .unwrap()
        .expect("nothing waits before it");
    assert_eq!(row.body, request.body);
    let due = |at| hub.store.due_consent_heads(at, &[]).unwrap();
    assert!(due(HELD_FOR_CALLER_MS + 999).is_empty());
    assert_eq!(due(HELD_FOR_CALLER_MS + 1_000), [row]);
}

/// A request waits for a provider that did not take it, and its user cancels it: the cancel waits behind it, so the
/// provider reads them in the order they were made. Revert check: attempt every new message at once, and the cancel
/// arrives first and the request after it, which then stays open.
#[tokio::test]
async fn a_cancel_waits_behind_the_request_it_takes_back() {
    let provider = hub();
    let (down, _) = peer("200 OK", "503 Service Unavailable", Duration::ZERO).await;
    let request = message(&provider, false);
    assert_eq!(
        send(&provider, &down, &request).await.unwrap(),
        Some(reason::QUEUED)
    );
    let (up, seen) = peer("200 OK", "202 Accepted", Duration::ZERO).await;
    let cancel = message(&provider, true);
    assert_eq!(
        send(&provider, &up, &cancel).await.unwrap(),
        Some(reason::QUEUED),
        "PLANT-CONSENT-ORDER: the cancel was sent past the request"
    );
    assert!(posts(&seen).is_empty(), "PLANT-CONSENT-ORDER");
    let worker = worker(&provider, &up);
    while let Some(row) = head(&provider) {
        assert_eq!(worker.attempt_and_settle(&row).await, Attempt::Delivered);
    }
    assert_eq!(posts(&seen), [request.body, cancel.body]);
    let told: Vec<_> = events(&provider)
        .into_iter()
        .filter_map(|event| event.consent)
        .map(|change| (change.state, change.message.unwrap()))
        .collect();
    assert_eq!(
        told,
        [
            ("delivered".to_owned(), "request".to_owned()),
            ("delivered".to_owned(), "cancel".to_owned())
        ]
    );
}

/// A message its provider takes at once is answered so, with nothing queued and no event; one it refuses is answered
/// `refused`, and is not retried.
#[tokio::test]
async fn a_caller_that_stays_hears_how_it_ended() {
    for (status, expected) in [
        ("202 Accepted", None),
        ("403 Forbidden", Some(reason::REFUSED)),
    ] {
        let provider = hub();
        let (access, seen) = peer("200 OK", status, Duration::ZERO).await;
        let request = message(&provider, false);
        assert_eq!(send(&provider, &access, &request).await.unwrap(), expected);
        assert!(head(&provider).is_none(), "{status}");
        assert!(events(&provider).is_empty(), "{status}");
        assert_eq!(posts(&seen).len(), 1, "{status}");
    }
}

/// A provider that was down for a day still gets a message once it is back, and the user hears that it arrived.
#[tokio::test]
async fn a_provider_back_after_a_day_gets_the_message() {
    let provider = hub();
    let (access, seen) = peer("200 OK", "202 Accepted", Duration::ZERO).await;
    let request = message(&provider, false);
    lock(&provider)
        .store
        .enqueue_consent(
            request.endpoint,
            request.variable,
            PEER,
            PEER,
            &request.body,
            now_ms() - DAY_MS - 60_000,
        )
        .unwrap();
    let worker = worker(&provider, &access);
    let row = head(&provider).unwrap();
    worker.settle(&row, &failed("not reached"), now_ms());
    let row = head(&provider).expect("a provider that is down for a day keeps its message");
    assert!(row.next_attempt_ms >= now_ms() + SLOW_BACKOFF_MS - 60_000);
    assert_eq!(worker.attempt_and_settle(&row).await, Attempt::Delivered);
    assert_eq!(posts(&seen), [request.body]);
    assert_eq!(
        said(&provider),
        ("delivered".into(), Some("request".into()), None)
    );
}
