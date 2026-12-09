use axum::http::{header, StatusCode};

use super::*;

#[tokio::test]
async fn a_problem_is_answered_with_its_status_media_type_and_body() {
    let response = NO_LOCAL_MEMBER.response();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        PROBLEM_JSON
    );
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        body["type"],
        "https://github.com/havenmessenger/interop/blob/main/docs/problems.md#no-local-member"
    );
    assert_eq!(body["status"], 404);
    assert_eq!(body["title"], NO_LOCAL_MEMBER.title);
    assert_eq!(body["detail"], NO_LOCAL_MEMBER.detail);
}

/// A problem answered with a wait carries it as `Retry-After`, delta-seconds, beside its usual status and body.
#[tokio::test]
async fn a_problem_with_a_wait_carries_retry_after() {
    let response = KEY_MATERIAL_RATE_LIMITED.response_retry_after(2_800);
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .map(|value| value.to_str().unwrap()),
        Some("2800"),
        "PLANT-RETRY-AFTER: no Retry-After"
    );
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        PROBLEM_JSON
    );
    for problem in [&KEY_MATERIAL_RATE_LIMITED, &CLIENT_RATE_LIMITED] {
        assert!(
            problem.detail.contains("Retry-After") && problem.detail.contains("UTC"),
            "PLANT-RATE-DETAIL: {} does not name its window and Retry-After",
            problem.anchor
        );
    }
}

#[test]
fn every_problem_anchor_is_on_the_problems_page() {
    let page = include_str!("../../docs/problems.md");
    for problem in ALL {
        assert!(
            page.contains(&format!("## {}\n", problem.anchor)),
            "docs/problems.md has no heading for {}",
            problem.anchor
        );
        assert!(
            page.contains(&problem.uri()),
            "docs/problems.md does not give {}'s URI",
            problem.anchor
        );
        assert!(
            page.contains(problem.title),
            "docs/problems.md does not give {}'s title",
            problem.anchor
        );
    }
}
