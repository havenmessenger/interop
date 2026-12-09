//! A peer pulling a Welcome queued for one of its own users (`GET /mimi/v1/welcome?user=`): asked for JSON, the answer
//! carries the room and the `RatchetTreeOption` the Welcome was queued with, which a joiner whose GroupInfo carries no
//! tree needs; not asked, it is the Welcome's bytes, as before.

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use tower::ServiceExt;

use super::tests::app;
use crate::http::SharedProvider;
use crate::peer::{PeerCert, PeerIdentity};
use crate::tls::certs_from_pem;
use crate::tls::tests::{issue, make_ca};

const CAROL: &str = "mimi://other.example/u/carol";
const CAROL_QUERY: &str = "mimi%3A%2F%2Fother.example%2Fu%2Fcarol";
const ROOM: &str = "mimi://havenmessenger.com/r/c2";

fn peer(name: &str) -> PeerCert {
    let (ca, _) = make_ca();
    let (cert_pem, _) = issue(&ca, vec![name.to_string()], "peer");
    let chain = certs_from_pem(cert_pem.as_bytes()).expect("chain");
    PeerCert(Some(PeerIdentity::new(chain[0].clone().into_owned())))
}

/// `from` pulls a Welcome for `user`, asking for JSON when `json`: the status, the content type and the body.
async fn pull(
    router: &Router,
    user: &str,
    from: &str,
    json: bool,
) -> (StatusCode, String, Vec<u8>) {
    let mut request = Request::builder().uri(format!("/mimi/v1/welcome?user={user}"));
    if json {
        request = request.header(header::ACCEPT, "application/json");
    }
    let mut request = request.body(Body::empty()).expect("request");
    request.extensions_mut().insert(peer(from));
    let response = router.clone().oneshot(request).await.expect("answer");
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, content_type, body)
}

fn queue(p: &SharedProvider, user: &str, room: Option<&str>, bytes: &[u8], tree: Option<&[u8]>) {
    p.lock()
        .unwrap()
        .store
        .enqueue_room_welcome(user, room, bytes, tree, 1)
        .unwrap();
}

/// Asked for JSON, a peer's pull hands out each Welcome with the room and the tree option its own row was queued with,
/// oldest first, and leaves out what a row has none of. Revert check: answer the bytes alone, as the route did, and the
/// joiner's tree is lost with the row.
#[tokio::test]
async fn a_peers_json_pull_carries_the_welcomes_tree() {
    let (router, p) = app();
    queue(&p, CAROL, Some(ROOM), b"welcome-1", Some(&[1, 9, 9]));
    queue(&p, CAROL, None, b"welcome-2", None);

    let (status, content_type, body) = pull(&router, CAROL_QUERY, "other.example", true).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        content_type.starts_with("application/json"),
        "{content_type}"
    );
    let item: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(item["bytes"], STANDARD.encode(b"welcome-1"), "{item}");
    assert_eq!(item["room"], ROOM, "{item}");
    assert_eq!(
        item["ratchet_tree_option"],
        STANDARD.encode([1, 9, 9]),
        "PLANT-PEER-WELCOME-TREE: a peer's pull did not carry the Welcome's tree: {item}"
    );

    let (_, _, body) = pull(&router, CAROL_QUERY, "other.example", true).await;
    let item: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let fields: Vec<&String> = item.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["bytes"], "a row with no room or tree: {item}");
    let (status, _, _) = pull(&router, CAROL_QUERY, "other.example", true).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Not asked for JSON, a peer's pull is the Welcome's bytes, as it always was; and a peer still pulls only for users of
/// a domain its proof authenticates. Revert check: answer JSON by default, and a peer reading bytes gets JSON.
#[tokio::test]
async fn a_peers_plain_pull_is_the_bytes_and_only_for_its_own_users() {
    let (router, p) = app();
    queue(&p, CAROL, Some(ROOM), b"welcome-1", Some(&[1, 9]));
    let (status, _, _) = pull(&router, CAROL_QUERY, "third.example", true).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "PLANT-PEER-WELCOME-GATE: a peer pulled another provider's user's Welcome"
    );
    let (status, content_type, body) = pull(&router, CAROL_QUERY, "other.example", false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body, b"welcome-1",
        "PLANT-PEER-WELCOME-RAW: the default pull is not the bytes"
    );
    assert!(
        !content_type.starts_with("application/json"),
        "{content_type}"
    );
}
