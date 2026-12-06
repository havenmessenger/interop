//! A user's KeyPackages on the client lane, kept per client: a client that tags what it publishes counts and withdraws
//! its own and leaves the user's other clients' in place; a request naming no client acts on all of them, as before
//! clients were told apart.

use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use super::client_lane_tests::{call, lane, signed};
use super::tests::real_keypackage_for;

const BOB: &str = "mimi://havenmessenger.com/u/bob";

fn publish(packages: usize, client: Option<&str>) -> String {
    let bobs = STANDARD.encode(real_keypackage_for(BOB.as_bytes()));
    let list = vec![format!("\"{bobs}\""); packages].join(",");
    match client {
        Some(client) => format!(r#"{{"key_packages":[{list}],"client":"{client}"}}"#),
        None => format!(r#"{{"key_packages":[{list}]}}"#),
    }
}

fn scope(client: &str) -> String {
    format!(r#"{{"client":"{client}"}}"#)
}

/// Bob's two clients publish two packages each, and his older client one untagged. Each tagged client counts its own;
/// one client's withdraw leaves the other's; `{}` (or no body) counts and withdraws all of them.
#[tokio::test]
async fn each_client_keeps_its_own_key_packages_on_the_lane() {
    let lane = lane("kp-clients");
    for client in [Some("device-a"), Some("device-b"), None] {
        let count = if client.is_some() { 2 } else { 1 };
        let (status, answer) = call(
            &lane.router,
            signed(
                &lane.key,
                "publishKeyPackages",
                BOB,
                &publish(count, client),
            ),
        )
        .await;
        assert_eq!(
            (status, answer["count"].as_u64()),
            (StatusCode::OK, Some(count as u64))
        );
    }
    let count = |body: String| {
        let router = &lane.router;
        let key = &lane.key;
        async move {
            let (status, answer) = call(router, signed(key, "keyPackageCount", BOB, &body)).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            answer["one_time"].as_u64().unwrap()
        }
    };
    assert_eq!(
        count(scope("device-a")).await,
        2,
        "PLANT-LANE-CLIENT-TAG-IGNORED: a client counts its own packages"
    );
    assert_eq!(count("{}".into()).await, 5);
    assert_eq!(
        count(String::new()).await,
        5,
        "an empty body is every package"
    );

    let (status, answer) = call(
        &lane.router,
        signed(&lane.key, "withdrawKeyPackages", BOB, &scope("device-b")),
    )
    .await;
    assert_eq!(
        (status, answer["count"].as_u64()),
        (StatusCode::OK, Some(2))
    );
    assert_eq!(
        count(scope("device-a")).await,
        2,
        "PLANT-LANE-CLIENT-WITHDRAW-ALL: one client's withdraw leaves the other's packages"
    );
    let (_, answer) = call(
        &lane.router,
        signed(&lane.key, "withdrawKeyPackages", BOB, "{}"),
    )
    .await;
    assert_eq!(answer["count"].as_u64(), Some(3));
    assert_eq!(count("{}".into()).await, 0);
}

/// A client tag is 1 to 64 letters, digits, `-` or `_`; any other is refused, on every call that takes one.
#[tokio::test]
async fn a_malformed_client_tag_is_refused() {
    let lane = lane("kp-clients-malformed");
    let long = "x".repeat(65);
    for tag in ["", "two words", "a/b", long.as_str()] {
        for (route, body) in [
            ("publishKeyPackages", publish(1, Some(tag))),
            ("keyPackageCount", scope(tag)),
            ("withdrawKeyPackages", scope(tag)),
        ] {
            let (status, _) = call(&lane.router, signed(&lane.key, route, BOB, &body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{route} with {tag:?}");
        }
    }
    let (status, _) = call(
        &lane.router,
        signed(&lane.key, "keyPackageCount", BOB, r#"{"other":1}"#),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "an unknown field is refused"
    );
}
