//! Whether a certificate can be the one this hub presents to its peers, asked before the hub starts. A peer's TLS stack
//! refuses a client certificate whose extended key usages leave out `clientAuth`, so a hub that presents one could
//! reach nobody.

use rustls::pki_types::UnixTime;

use crate::tls::certs_from_pem;

/// Refuse a certificate that a peer refuses for its extended key usages. `setting` is the setting that named it. The
/// check is the verifier's own, the one a peer running this hub uses: a certificate that lists no usages passes.
/// Nothing else is judged here, neither who issued the certificate nor its dates.
pub fn require_client_auth(cert_pem: &[u8], setting: &str) -> anyhow::Result<()> {
    let chain = certs_from_pem(cert_pem)?;
    let leaf = webpki::EndEntityCert::try_from(&chain[0])
        .map_err(|error| anyhow::anyhow!("{setting} cannot be read as a certificate: {error}"))?;
    // With no trust anchor this never succeeds. The usages are checked before an issuer is looked for, so a certificate
    // that may act as a client fails on its issuer instead.
    let verified = leaf.verify_for_usage(
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .all,
        &[],
        &[],
        UnixTime::now(),
        webpki::KeyUsage::client_auth(),
        None,
        None,
    );
    if let Err(webpki::Error::RequiredEkuNotFoundContext(_)) = verified {
        anyhow::bail!(
            "{setting} cannot be the client certificate of this hub's requests to other providers: its extended key \
             usages leave out clientAuth, and a peer refuses it. Either name a certificate that has clientAuth in \
             MIMI_CLIENT_CERT and MIMI_CLIENT_KEY, or have the hub sign its requests instead, with MIMI_SIGNING_KEY \
             and MIMI_SIGNING_SELECTOR and no MIMI_CLIENT_CERT"
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "client_certificate_tests.rs"]
mod tests;
