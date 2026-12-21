//! Who is on the other end of a connection.
//!
//! Protocol-07 §4.1: the TLS connection between providers is mutually authenticated, and the certificates presented in
//! the handshake "MUST authenticate the source and target provider domains, according to [RFC6125]". The server
//! configuration (`tls`) already refuses a client certificate that does not chain to the configured client CA. This
//! module carries the certificate that passed to the request handlers, and answers the one question they ask of it:
//! does it authenticate this provider domain?
//!
//! A certificate authenticates a domain when it is valid for it as a DNS name: a `dNSName` subject alternative name
//! that matches exactly or by a leftmost wildcard label. The common name is not read, as RFC 6125 has it. The check is
//! rustls's own (`verify_server_name`), so this crate parses no certificate itself.
//!
//! Which names a CA may issue for is `MIMI_CLIENT_CA_DOMAINS` (`crate::client_ca_domains`): with it, a certificate
//! authenticates a domain only when the CA its chain anchors to is bound to that domain. Without it, any CA in the
//! configured client CA bundle can issue a certificate for any name. See DIVERGENCES.md, DIV-16.

use std::future::Future;
use std::io;
use std::pin::Pin;

use axum::middleware::AddExtension;
use axum::Extension;
use axum_server::accept::Accept;
use axum_server::tls_rustls::RustlsAcceptor;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::ParsedCertificate;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::server::TlsStream;
use tower::Layer;

/// Who a peer proved itself to be: the end-entity certificate it presented in the TLS handshake, or the provider domain
/// whose DNS-published key signed its request (draft-atwood-mimi-provider-auth §5.3, checked by `provider_auth`).
#[derive(Clone, Debug)]
pub struct PeerIdentity {
    proof: Proof,
    /// For a certificate: the domains its anchoring CA may name.
    bound: crate::client_ca_domains::Bound,
}

#[derive(Clone, Debug)]
enum Proof {
    Certificate(CertificateDer<'static>),
    Signed(String),
}

impl PeerIdentity {
    /// A certificate whose CA is not bound to any domains (no `MIMI_CLIENT_CA_DOMAINS`).
    pub fn new(end_entity: CertificateDer<'static>) -> Self {
        Self::bound_to(end_entity, crate::client_ca_domains::Bound::Unbound)
    }

    /// A certificate whose anchoring CA may name the domains `bound` allows.
    pub fn bound_to(
        end_entity: CertificateDer<'static>,
        bound: crate::client_ca_domains::Bound,
    ) -> Self {
        Self {
            proof: Proof::Certificate(end_entity),
            bound,
        }
    }

    /// A peer whose request a key published for `domain` signed. Only the provider-auth gate makes one.
    pub fn signed(domain: &str) -> Self {
        Self {
            proof: Proof::Signed(domain.to_ascii_lowercase()),
            bound: crate::client_ca_domains::Bound::Unbound,
        }
    }

    /// The proof as the log names it: the certificate by its SHA-256 (as `openssl x509 -fingerprint -sha256` has it,
    /// without the colons), or a signature.
    pub fn proof(&self) -> String {
        match &self.proof {
            Proof::Certificate(end_entity) => format!(
                "certificate sha256={}",
                crate::client_ca_domains::fingerprint(end_entity.as_ref())
            ),
            Proof::Signed(_) => "signature".to_owned(),
        }
    }

    /// True when the peer is proven to speak for `domain`: a certificate valid for it as a DNS name, or a signature by
    /// a key published for it. An IP address is never a provider domain.
    pub fn authenticates(&self, domain: &str) -> bool {
        let Ok(name) = ServerName::try_from(domain.to_owned()) else {
            return false;
        };
        if !matches!(name, ServerName::DnsName(_)) {
            return false;
        }
        match &self.proof {
            Proof::Signed(signed) => signed.eq_ignore_ascii_case(domain),
            Proof::Certificate(end_entity) => {
                let Ok(parsed) = ParsedCertificate::try_from(end_entity) else {
                    return false;
                };
                rustls::client::verify_server_name(&parsed, &name).is_ok()
                    && self.bound.allows(domain)
            }
        }
    }
}

/// What the acceptor puts on every request of a connection: the peer's certificate, or `None` where the connection
/// presented none. A connection may present none; the provider-auth gate then admits a request only with a valid
/// signature, and replaces this with the signed domain. A router that is not behind this acceptor has no `PeerCert` at
/// all, and its handlers treat that as an unauthenticated peer.
#[derive(Clone, Debug)]
pub struct PeerCert(pub Option<PeerIdentity>);

/// Wraps the rustls acceptor and hands each request the peer's certificate as a [`PeerCert`] extension.
#[derive(Clone)]
pub struct PeerIdentityAcceptor {
    inner: RustlsAcceptor,
    ca_domains: std::sync::Arc<crate::client_ca_domains::ClientCaDomains>,
}

impl PeerIdentityAcceptor {
    pub fn new(
        inner: RustlsAcceptor,
        ca_domains: std::sync::Arc<crate::client_ca_domains::ClientCaDomains>,
    ) -> Self {
        Self { inner, ca_domains }
    }
}

impl<I, S> Accept<I, S> for PeerIdentityAcceptor
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = TlsStream<I>;
    type Service = AddExtension<S, PeerCert>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let acceptor = self.inner.clone();
        let ca_domains = self.ca_domains.clone();
        Box::pin(async move {
            let (stream, service) = acceptor.accept(stream, service).await?;
            let peer = stream.get_ref().1.peer_certificates().and_then(|chain| {
                let bound = ca_domains.bound_for(chain);
                chain
                    .first()
                    .map(|cert| PeerIdentity::bound_to(cert.clone().into_owned(), bound))
            });
            Ok((stream, Extension(PeerCert(peer)).layer(service)))
        })
    }
}

/// The provider domain a `From` header names (§4.1): the addr-spec `mimi@<domain>`, lowercased. Anything else, a
/// display name or a different local part included, names no provider.
pub fn provider_of_from_header(value: &str) -> Option<String> {
    let (local, domain) = value.split_once('@')?;
    if local != "mimi" || domain.is_empty() || domain.contains(['@', '<', '>', ' ', ',', ';']) {
        return None;
    }
    Some(domain.to_ascii_lowercase())
}
