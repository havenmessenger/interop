//! The shared answers to the `did_webvh` vectors (`tests/vectors/didwebvh/answers.txt`, see its PROVENANCE): this
//! hub's reader and group rules must give the answers the file records, the same file havenmessenger/crypto's tests
//! hold their own reader to. Two readers that disagree on one credential split a room (draft-atwood-mls-didwebvh-
//! credential §Deterministic Validation), so any change in an answer, here or there, fails the reader that moved.
//!
//! The file has one line per case, tab-separated, `-` for none:
//!
//! - `log`/`dif` name, `verified` or `refused`, SCID, `mimi:` URI, authorized keys (hex, comma-separated, sorted);
//! - `binding` log, signature key, `bound` or `unbound`;
//! - `successor` old, new, the credential's own rule (§Successor Credentials, each log bound to its leaf's key), the
//!   MIMI rule ([`is_successor`]: also the same `mimi:` URI), `yes` or `no`;
//! - `successor-uri` the same, for the renewals in `uri_successors.json`, whose logs name a `mimi:` URI;
//! - `commit`/`join` name, `accepted` or `refused:` the rule broken.

use std::fmt::Write as _;

use mls_didwebvh::{DidWebvhCredential, DidWebvhHeads};
use openmls::prelude::{Credential, CredentialType};
use serde_json::Value;

use super::{commit_on_records, did_webvh_leaves, join_on_records};
use crate::credential::{is_successor, mimi_user_uri, verified_log, verify_log};
use crate::didwebvh_fixtures::SUGGESTED;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/didwebvh/vectors.json")).unwrap()
}

fn text<'a>(v: &'a Value, field: &str) -> &'a str {
    v[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} in {v}"))
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn did_webvh(content: Vec<u8>) -> Credential {
    Credential::new(CredentialType::Other(SUGGESTED), content)
}

fn credential_of(vectors: &Value, log: &str) -> Credential {
    let entry = vectors["logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == log)
        .unwrap_or_else(|| panic!("no log {log}"));
    did_webvh(hex(text(entry, "credential_tls")))
}

fn yes(answer: bool) -> &'static str {
    if answer {
        "yes"
    } else {
        "no"
    }
}

/// A verified log's answer: SCID, `mimi:` URI and authorized keys.
fn log_answer(credential: &Credential) -> String {
    verify_log(credential).map_or_else(
        || "refused\t-\t-\t-".to_owned(),
        |log| {
            let keys: Vec<String> = log.authorized_keys().iter().map(|k| to_hex(k)).collect();
            format!(
                "verified\t{}\t{}\t{}",
                log.scid(),
                mimi_user_uri(&log).unwrap_or("-"),
                if keys.is_empty() {
                    "-".to_owned()
                } else {
                    keys.join(",")
                }
            )
        },
    )
}

/// The credential's own successor rule: each log verifies and authorizes its leaf's key, and the draft's
/// §Successor Credentials holds.
fn credential_rule(old: (&Credential, &[u8]), new: (&Credential, &[u8])) -> bool {
    match (verified_log(old.0, old.1), verified_log(new.0, new.1)) {
        (Some(before), Some(after)) => mls_didwebvh::rules::is_valid_successor(&before, &after),
        _ => false,
    }
}

/// The draft's name for the rule a refusal's words name: the vectors' own vocabulary.
fn rule_token(words: &str) -> &'static str {
    [
        ("authorize its key", "key-not-in-head"),
        ("Expected Heads", "newest-lacks-reference"),
        ("Record matches", "extension-mismatch"),
        ("Consistency", "consistency"),
        ("Authorization", "unauthorized"),
        ("has no entry", "missing-entry"),
        ("newer than", "newer-than-recorded"),
        ("authorized_keys do not match", "keys-mismatch"),
    ]
    .into_iter()
    .find(|(needle, _)| words.contains(needle))
    .map_or("other", |(_, token)| token)
}

fn verdict(answer: Result<(), &str>) -> String {
    answer.map_or_else(
        |words| format!("refused:{}", rule_token(words)),
        |()| "accepted".to_owned(),
    )
}

fn record(v: &Value) -> DidWebvhHeads {
    DidWebvhHeads::decode(&hex(text(v, "tls"))).unwrap()
}

fn leaves_of(vectors: &Value, v: &Value) -> Vec<(Credential, Vec<u8>)> {
    v["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|leaf| {
            (
                credential_of(vectors, text(leaf, "log")),
                hex(text(leaf, "signature_key")),
            )
        })
        .collect()
}

/// This hub's answers to every case, in the file's form.
fn answers() -> String {
    let vectors = vectors();
    let mut out = String::from(
        "# Answers to tests/vectors/didwebvh, one line per case; see its PROVENANCE.\n",
    );
    for entry in vectors["logs"].as_array().unwrap() {
        let credential = did_webvh(hex(text(entry, "credential_tls")));
        writeln!(
            out,
            "log\t{}\t{}",
            text(entry, "name"),
            log_answer(&credential)
        )
        .unwrap();
    }
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/vectors/didwebvh/dif");
    let mut scenarios: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    scenarios.sort();
    for scenario in scenarios {
        let name = scenario.file_name().unwrap().to_string_lossy().into_owned();
        let log = std::fs::read(scenario.join("did.jsonl")).unwrap();
        let witness = std::fs::read(scenario.join("did-witness.json")).unwrap_or_default();
        let credential = did_webvh(
            DidWebvhCredential::new(log, witness)
                .unwrap()
                .encode()
                .unwrap(),
        );
        writeln!(out, "dif\t{name}\t{}", log_answer(&credential)).unwrap();
    }
    for v in vectors["binding"].as_array().unwrap() {
        let leaf = &v["leaf"];
        let key = text(leaf, "signature_key");
        let bound = verified_log(&credential_of(&vectors, text(leaf, "log")), &hex(key)).is_some();
        writeln!(
            out,
            "binding\t{}\t{key}\t{}",
            text(leaf, "log"),
            if bound { "bound" } else { "unbound" }
        )
        .unwrap();
    }
    for v in vectors["successor"].as_array().unwrap() {
        let (old, new) = (
            credential_of(&vectors, text(v, "old")),
            credential_of(&vectors, text(v, "new")),
        );
        let key = |credential: &Credential| {
            verify_log(credential)
                .and_then(|log| log.authorized_keys().iter().next().copied())
                .map(|key| key.to_vec())
                .unwrap_or_default()
        };
        let (old_key, new_key) = (key(&old), key(&new));
        writeln!(
            out,
            "successor\t{}\t{}\tcredential:{}\tmimi:{}",
            text(v, "old"),
            text(v, "new"),
            yes(credential_rule((&old, &old_key), (&new, &new_key))),
            yes(is_successor((&old, &old_key), (&new, &new_key))),
        )
        .unwrap();
    }
    let cases: Value = serde_json::from_str(include_str!(
        "../../tests/vectors/didwebvh/uri_successors.json"
    ))
    .unwrap();
    for case in cases.as_array().unwrap() {
        let part = |field: &str| hex(text(case, field));
        let (old, new) = (
            did_webvh(part("old_credential_tls")),
            did_webvh(part("new_credential_tls")),
        );
        let (old_key, new_key) = (part("old_signature_key"), part("new_signature_key"));
        writeln!(
            out,
            "successor-uri\t{}\tcredential:{}\tmimi:{}",
            text(case, "name"),
            yes(credential_rule((&old, &old_key), (&new, &new_key))),
            yes(is_successor((&old, &old_key), (&new, &new_key))),
        )
        .unwrap();
    }
    for v in vectors["commits"].as_array().unwrap() {
        let answer = did_webvh_leaves(leaves_of(&vectors, v).into_iter()).and_then(|leaves| {
            commit_on_records(
                Some(&record(&v["previous"])),
                Some(&record(&v["resulting"])),
                &leaves,
            )
        });
        writeln!(out, "commit\t{}\t{}", text(v, "name"), verdict(answer)).unwrap();
    }
    for v in vectors["joins"].as_array().unwrap() {
        let answer = did_webvh_leaves(leaves_of(&vectors, v).into_iter())
            .and_then(|leaves| join_on_records(Some(&record(&v["heads"])), &leaves));
        writeln!(out, "join\t{}\t{}", text(v, "name"), verdict(answer)).unwrap();
    }
    out
}

#[test]
fn this_hubs_answers_are_the_shared_answers() {
    let ours = answers();
    let shared = include_str!("../../tests/vectors/didwebvh/answers.txt");
    if ours != shared {
        let first = ours
            .lines()
            .zip(shared.lines())
            .find(|(a, b)| a != b)
            .map_or_else(
                || "the files differ in length".to_owned(),
                |(a, b)| format!("ours: {a}\nshared: {b}"),
            );
        panic!("PLANT-ANSWERS: this hub's answers differ from the shared answers:\n{first}");
    }
}
