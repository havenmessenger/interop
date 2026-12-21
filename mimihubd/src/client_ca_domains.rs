//! Which provider domains each client CA may name (`MIMI_CLIENT_CA_DOMAINS`).
//!
//! The handshake proves a peer's certificate chains to one of the CAs in `MIMI_CLIENT_CA`; on its own that lets any of
//! them issue a certificate for any provider domain (DIVERGENCES.md, DIV-16), including this hub's own, whose users'
//! queues a certificate naming it may pull. With this setting each CA is bound to the domains it may name: the acceptor
//! finds which CA anchors the presented chain, and [`crate::peer::PeerIdentity::authenticates`] then also requires the
//! domain to be one of that CA's. A CA the file does not list names nothing. Without the setting nothing is bound and
//! the hub says so at start.
//!
//! The file is TOML, one entry per CA, keyed by the SHA-256 of the CA certificate's DER (the fingerprint the hub logs as
//! "client CA in the bundle"):
//!
//! ```toml
//! [[ca]]
//! sha256 = "9c2269d1…"
//! domains = ["mimi.example.org", "*.fleets.example.org"]
//! ```
//!
//! A domain is an exact DNS name or a leftmost `*.` label standing for exactly one label. An entry for a CA that is not
//! in the bundle, a repeated entry, an empty domain list or a malformed name is refused at start.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{bail, Context};
use rustls::pki_types::{CertificateDer, UnixTime};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// One domain a CA may name: an exact name, or every name one label below a suffix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainPattern {
    Exact(String),
    /// `*.suffix`: exactly one label, then `suffix`.
    OneLabelUnder(String),
}

impl DomainPattern {
    fn parse(text: &str) -> anyhow::Result<Self> {
        let lower = text.to_ascii_lowercase();
        let (wild, name) = match lower.strip_prefix("*.") {
            Some(rest) => (true, rest.to_owned()),
            None => (false, lower),
        };
        let labels: Vec<&str> = name.split('.').collect();
        let ldh = |label: &str| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        // An all-digit last label is an address, not a domain: no top-level domain is numeric.
        let numeric_tld = labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()));
        if labels.len() < 2
            || name.len() > 253
            || numeric_tld
            || !labels.iter().all(|label| ldh(label))
        {
            bail!("{text:?} is not a DNS name or a `*.` name");
        }
        Ok(if wild {
            Self::OneLabelUnder(name)
        } else {
            Self::Exact(name)
        })
    }

    /// Whether `domain` (a DNS name) is one this pattern allows.
    pub fn allows(&self, domain: &str) -> bool {
        let domain = domain.to_ascii_lowercase();
        match self {
            Self::Exact(name) => domain == *name,
            Self::OneLabelUnder(suffix) => domain
                .strip_suffix(suffix.as_str())
                .and_then(|head| head.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.')),
        }
    }
}

/// What a peer's CA may name: everything (no setting), or a list (possibly empty).
#[derive(Clone, Debug)]
pub enum Bound {
    Unbound,
    To(Arc<Vec<DomainPattern>>),
}

impl Bound {
    pub fn allows(&self, domain: &str) -> bool {
        match self {
            Self::Unbound => true,
            Self::To(patterns) => patterns.iter().any(|pattern| pattern.allows(domain)),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    ca: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    sha256: String,
    domains: Vec<String>,
}

/// The client CAs and, when the setting is present, what each may name.
#[derive(Debug)]
pub struct ClientCaDomains {
    /// Each CA in the bundle: its fingerprint and DER.
    cas: Vec<(String, CertificateDer<'static>)>,
    /// None without the setting; with it, the patterns per fingerprint (a CA absent here names nothing).
    bindings: Option<HashMap<String, Arc<Vec<DomainPattern>>>>,
}

pub(crate) fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl ClientCaDomains {
    /// Nothing bound: every CA may name any domain, as without the setting.
    pub fn unbound(client_ca_pem: &[u8]) -> anyhow::Result<Self> {
        Ok(Self {
            cas: Self::cas(client_ca_pem)?,
            bindings: None,
        })
    }

    /// The bindings `toml` states for the CAs of `client_ca_pem`.
    pub fn bound(client_ca_pem: &[u8], toml_text: &str) -> anyhow::Result<Self> {
        let cas = Self::cas(client_ca_pem)?;
        let file: File =
            toml::from_str(toml_text).context("MIMI_CLIENT_CA_DOMAINS is not the expected TOML")?;
        let mut bindings = HashMap::new();
        for entry in file.ca {
            let sha = entry.sha256.to_ascii_lowercase();
            if !cas.iter().any(|(fp, _)| *fp == sha) {
                bail!("MIMI_CLIENT_CA_DOMAINS binds {sha}, which is not a CA in MIMI_CLIENT_CA");
            }
            if entry.domains.is_empty() {
                bail!("MIMI_CLIENT_CA_DOMAINS gives {sha} no domains (leave a CA out to let it name nothing)");
            }
            let patterns = entry
                .domains
                .iter()
                .map(|domain| DomainPattern::parse(domain))
                .collect::<anyhow::Result<Vec<_>>>()
                .with_context(|| format!("MIMI_CLIENT_CA_DOMAINS, entry {sha}"))?;
            if bindings.insert(sha.clone(), Arc::new(patterns)).is_some() {
                bail!("MIMI_CLIENT_CA_DOMAINS binds {sha} twice");
            }
        }
        Ok(Self {
            cas,
            bindings: Some(bindings),
        })
    }

    fn cas(client_ca_pem: &[u8]) -> anyhow::Result<Vec<(String, CertificateDer<'static>)>> {
        Ok(crate::tls::certs_from_pem(client_ca_pem)
            .context("MIMI_CLIENT_CA")?
            .into_iter()
            .map(|cert| (fingerprint(cert.as_ref()), cert))
            .collect())
    }

    /// One line per CA for the start log: what it may name.
    pub fn describe(&self) -> Vec<String> {
        self.cas
            .iter()
            .map(|(fp, _)| match &self.bindings {
                None => format!("client CA sha256={fp} may name any provider domain (unbound: set MIMI_CLIENT_CA_DOMAINS, DIV-16)"),
                Some(map) => match map.get(fp) {
                    None => format!("client CA sha256={fp} names no provider domain"),
                    Some(patterns) => format!(
                        "client CA sha256={fp} names: {}",
                        patterns
                            .iter()
                            .map(|p| match p {
                                DomainPattern::Exact(name) => name.clone(),
                                DomainPattern::OneLabelUnder(suffix) => format!("*.{suffix}"),
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                },
            })
            .collect()
    }

    /// What the CA anchoring `chain` (end entity first) may name. Unbound without the setting; with it, the anchoring
    /// CA's list, or nothing when no CA of the bundle anchors the chain (the handshake should not have let it through).
    pub fn bound_for(&self, chain: &[CertificateDer<'_>]) -> Bound {
        let Some(map) = &self.bindings else {
            return Bound::Unbound;
        };
        let nothing = Bound::To(Arc::new(Vec::new()));
        let Some((end_entity, intermediates)) = chain.split_first() else {
            return nothing;
        };
        let Ok(ee) = webpki::EndEntityCert::try_from(end_entity) else {
            return nothing;
        };
        let algs = rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .all;
        let now = UnixTime::now();
        for (fp, ca) in &self.cas {
            let Ok(anchor) = webpki::anchor_from_trusted_cert(ca) else {
                continue;
            };
            let anchors = [anchor];
            let verified = ee.verify_for_usage(
                algs,
                &anchors,
                intermediates,
                now,
                webpki::KeyUsage::client_auth(),
                None,
                None,
            );
            if verified.is_ok() {
                return map.get(fp).map(|p| Bound::To(p.clone())).unwrap_or(nothing);
            }
        }
        nothing
    }
}

#[cfg(test)]
#[path = "client_ca_domains_tests.rs"]
mod tests;
