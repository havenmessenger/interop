//! Which providers' proofs the hub has accepted since it started, so each is logged once: the operator can say whether a
//! provider has called, and whether by its certificate or by its signature. A request refused for its proof is logged
//! where it is refused (`provider_auth.rs`).

use std::collections::HashSet;
use std::sync::Mutex;

/// The most (provider, proof) pairs remembered. Each was authenticated, so the count follows the providers this hub
/// deals with and the keys and certificates they renew; past it no further pair is logged.
const MAX_SEEN: usize = 4096;

#[derive(Debug, Default)]
pub struct PeersSeen(Mutex<HashSet<(String, String)>>);

impl PeersSeen {
    /// The line for a request accepted from `domain` by `proof`, the first time this pair is seen.
    pub fn first(&self, domain: &str, proof: &str) -> Option<String> {
        let mut seen = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if seen.len() >= MAX_SEEN {
            return None;
        }
        seen.insert((domain.to_ascii_lowercase(), proof.to_owned()))
            .then(|| format!("[mimihubd] provider auth accepted {domain} by {proof}"))
    }
}

#[cfg(test)]
#[path = "peers_seen_tests.rs"]
mod tests;
