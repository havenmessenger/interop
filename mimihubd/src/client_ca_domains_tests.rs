use super::*;
use crate::peer::PeerIdentity;
use crate::tls::certs_from_pem;
use crate::tls::tests::{issue, make_ca};

fn fp(pem: &str) -> String {
    fingerprint(certs_from_pem(pem.as_bytes()).unwrap()[0].as_ref())
}

fn chain(cert_pem: &str) -> Vec<CertificateDer<'static>> {
    certs_from_pem(cert_pem.as_bytes()).unwrap()
}

/// Two CAs in one bundle (with the same subject name, as two throwaway CAs have), and a bindings file for the first only.
fn two_cas() -> (
    (rcgen::Issuer<'static, rcgen::KeyPair>, String),
    (rcgen::Issuer<'static, rcgen::KeyPair>, String),
    String,
) {
    let a = make_ca();
    let b = make_ca();
    let bundle = format!("{}{}", a.1, b.1);
    (a, b, bundle)
}

#[test]
fn a_pattern_allows_its_name_or_exactly_one_label_under_it() {
    let exact = DomainPattern::parse("Mimi.Example.org").unwrap();
    assert!(exact.allows("mimi.example.org"));
    assert!(!exact.allows("x.mimi.example.org"));
    let wild = DomainPattern::parse("*.fleets.example.org").unwrap();
    assert!(wild.allows("ententefed.fleets.example.org"));
    assert!(
        !wild.allows("fleets.example.org"),
        "the suffix itself is not one label under it"
    );
    assert!(
        !wild.allows("a.b.fleets.example.org"),
        "two labels are not one"
    );
    assert!(
        !wild.allows("evilfleets.example.org"),
        "a label boundary, not a string suffix"
    );
}

#[test]
fn refused_a_name_that_is_not_one() {
    for bad in [
        "",
        "localhost",
        "*.",
        "a..b",
        "-a.example",
        "a_b.example",
        "*.*.example.org",
        "203.0.113.7",
    ] {
        assert!(DomainPattern::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn refused_a_binding_for_a_ca_not_in_the_bundle_or_given_twice_or_given_nothing() {
    let (a, b, _) = two_cas();
    let only_a = a.1.clone();
    let other = format!(
        "[[ca]]\nsha256 = \"{}\"\ndomains = [\"b.example\"]\n",
        fp(&b.1)
    );
    let err = ClientCaDomains::bound(only_a.as_bytes(), &other).unwrap_err();
    assert!(
        format!("{err:#}").contains("not a CA in MIMI_CLIENT_CA"),
        "{err:#}"
    );
    let twice = format!(
        "[[ca]]\nsha256 = \"{0}\"\ndomains = [\"a.example\"]\n[[ca]]\nsha256 = \"{0}\"\ndomains = [\"a.example\"]\n",
        fp(&a.1)
    );
    assert!(ClientCaDomains::bound(only_a.as_bytes(), &twice).is_err());
    let empty = format!("[[ca]]\nsha256 = \"{}\"\ndomains = []\n", fp(&a.1));
    assert!(ClientCaDomains::bound(only_a.as_bytes(), &empty).is_err());
    assert!(
        ClientCaDomains::bound(only_a.as_bytes(), "[[ca]]\nsha = \"x\"\n").is_err(),
        "unknown field"
    );
}

#[test]
fn a_chain_is_bound_to_the_domains_of_the_ca_that_signed_it_and_an_unlisted_ca_names_nothing() {
    let (a, b, bundle) = two_cas();
    let toml = format!(
        "[[ca]]\nsha256 = \"{}\"\ndomains = [\"a.example\", \"*.fleets.a.example\"]\n",
        fp(&a.1)
    );
    let domains = ClientCaDomains::bound(bundle.as_bytes(), &toml).unwrap();

    let (from_a, _) = issue(&a.0, vec!["a.example".into(), "b.example".into()], "peer-a");
    let bound = domains.bound_for(&chain(&from_a));
    assert!(bound.allows("a.example"));
    assert!(bound.allows("x.fleets.a.example"));
    assert!(
        !bound.allows("b.example"),
        "PLANT-CA-NAMES-ANY: A's certificate also names b.example, A may not"
    );

    let (from_b, _) = issue(&b.0, vec!["b.example".into()], "peer-b");
    assert!(
        !domains.bound_for(&chain(&from_b)).allows("b.example"),
        "B is in the bundle but not in the file: it names nothing"
    );
    let lines = domains.describe();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("names: a.example, *.fleets.a.example")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with("names no provider domain")),
        "{lines:?}"
    );
}

#[test]
fn without_the_setting_every_ca_names_any_domain_and_says_so() {
    let (a, _b, bundle) = two_cas();
    let domains = ClientCaDomains::unbound(bundle.as_bytes()).unwrap();
    let (from_a, _) = issue(&a.0, vec!["b.example".into()], "peer-a");
    assert!(domains.bound_for(&chain(&from_a)).allows("b.example"));
    assert!(domains.describe().iter().all(|l| l.contains("unbound")));
}

#[test]
fn a_certificate_authenticates_only_the_domains_its_ca_may_name() {
    let (a, _b, bundle) = two_cas();
    let toml = format!(
        "[[ca]]\nsha256 = \"{}\"\ndomains = [\"a.example\"]\n",
        fp(&a.1)
    );
    let domains = ClientCaDomains::bound(bundle.as_bytes(), &toml).unwrap();
    // A's certificate carries this hub's own domain as well: bound, it no longer speaks for it.
    let (cert, _) = issue(
        &a.0,
        vec!["a.example".into(), "hub.example".into()],
        "peer-a",
    );
    let der = chain(&cert);
    let peer = PeerIdentity::bound_to(der[0].clone(), domains.bound_for(&der));
    assert!(peer.authenticates("a.example"));
    assert!(
        !peer.authenticates("hub.example"),
        "PLANT-AUTHENTICATES-IGNORES-BINDING: a certificate from A naming the hub's own domain"
    );
    assert!(
        PeerIdentity::new(der[0].clone()).authenticates("hub.example"),
        "unbound, as without the setting"
    );
}
