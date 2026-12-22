//! A certificate is refused for lacking `clientAuth` and for nothing else.

use super::*;
use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};

/// A certificate for `hub.example` with these extended key usages, signed by a CA the check is not told of.
fn certificate(usages: Vec<rcgen::ExtendedKeyUsagePurpose>) -> String {
    let (ca, _) = crate::tls::tests::make_ca();
    let mut params = rcgen::CertificateParams::new(vec!["hub.example".to_owned()]).unwrap();
    params.extended_key_usages = usages;
    let key = rcgen::KeyPair::generate().unwrap();
    params.signed_by(&key, &ca).unwrap().pem()
}

#[test]
fn a_certificate_for_servers_only_is_refused_with_the_ways_out() {
    let refused = require_client_auth(certificate(vec![ServerAuth]).as_bytes(), "MIMI_SERVER_CERT")
        .expect_err("CLIENT-AUTH-REQUIRED: every peer refuses this certificate")
        .to_string();
    for named in [
        "MIMI_SERVER_CERT",
        "clientAuth",
        "MIMI_CLIENT_CERT",
        "MIMI_CLIENT_KEY",
        "MIMI_SIGNING_KEY",
        "MIMI_SIGNING_SELECTOR",
    ] {
        assert!(refused.contains(named), "{named} is named: {refused}");
    }
}

#[test]
fn a_certificate_a_peer_takes_is_not_refused() {
    for usages in [vec![], vec![ClientAuth], vec![ServerAuth, ClientAuth]] {
        let said = format!("{usages:?}");
        assert!(
            require_client_auth(certificate(usages).as_bytes(), "MIMI_SERVER_CERT").is_ok(),
            "{said}"
        );
    }
}

#[test]
fn only_the_hubs_own_certificate_in_a_chain_is_judged() {
    let chain = certificate(vec![ClientAuth]) + &certificate(vec![ServerAuth]);
    assert!(require_client_auth(chain.as_bytes(), "MIMI_CLIENT_CERT").is_ok());
}

#[test]
fn a_file_without_a_certificate_is_an_error() {
    assert!(require_client_auth(b"", "MIMI_CLIENT_CERT").is_err());
}
