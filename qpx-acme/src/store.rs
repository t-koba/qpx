use arc_swap::ArcSwap;
use rustls::sign::CertifiedKey;
use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::Arc;

/// Copy-on-write map: readers never lock, writers clone the map on change.
struct CowMap<K, V> {
    entries: ArcSwap<HashMap<K, V>>,
}

impl<K: Clone + Eq + Hash, V: Clone> CowMap<K, V> {
    fn new() -> Self {
        Self {
            entries: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.entries.load().get(key).cloned()
    }

    fn insert(&self, key: K, value: V) {
        let mut next = (**self.entries.load()).clone();
        next.insert(key, value);
        self.entries.store(Arc::new(next));
    }

    fn remove<Q>(&self, key: &Q)
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let mut next = (**self.entries.load()).clone();
        next.remove(key);
        self.entries.store(Arc::new(next));
    }

    fn retain(&self, mut keep: impl FnMut(&K) -> bool) {
        let current = self.entries.load();
        let mut next = (**current).clone();
        next.retain(|key, _| keep(key));
        if next.len() != current.len() {
            self.entries.store(Arc::new(next));
        }
    }
}

/// TLS certificate store populated by ACME renewals.
pub struct AcmeCertStore {
    by_sni: CowMap<String, Arc<CertifiedKey>>,
}

impl AcmeCertStore {
    pub(crate) fn new() -> Self {
        Self {
            by_sni: CowMap::new(),
        }
    }

    /// Returns a certificate for the given SNI name.
    pub fn get(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        self.by_sni.get(&sni.to_ascii_lowercase())
    }

    pub(crate) fn upsert(&self, sni: String, key: Arc<CertifiedKey>) {
        self.by_sni.insert(sni.to_ascii_lowercase(), key);
    }

    /// Drops entries for SNIs that are no longer managed by ACME.
    pub(crate) fn retain_snis(&self, desired: &HashSet<String>) {
        self.by_sni.retain(|sni| desired.contains(sni));
    }
}

#[cfg(feature = "http3")]
/// QUIC certificate store populated by ACME renewals.
pub struct AcmeQuicCertStore {
    by_sni: CowMap<String, Arc<quinn::rustls::sign::CertifiedKey>>,
}

#[cfg(feature = "http3")]
impl AcmeQuicCertStore {
    pub(crate) fn new() -> Self {
        Self {
            by_sni: CowMap::new(),
        }
    }

    /// Returns a QUIC certificate for the given SNI name.
    pub fn get(&self, sni: &str) -> Option<Arc<quinn::rustls::sign::CertifiedKey>> {
        self.by_sni.get(&sni.to_ascii_lowercase())
    }

    pub(crate) fn upsert(&self, sni: String, key: Arc<quinn::rustls::sign::CertifiedKey>) {
        self.by_sni.insert(sni.to_ascii_lowercase(), key);
    }

    /// Drops entries for SNIs that are no longer managed by ACME.
    pub(crate) fn retain_snis(&self, desired: &HashSet<String>) {
        self.by_sni.retain(|sni| desired.contains(sni));
    }
}

pub(crate) struct Http01TokenStore {
    by_token: CowMap<String, String>,
}

pub(crate) struct TlsAlpn01CertStore {
    by_sni: CowMap<String, Arc<CertifiedKey>>,
}

impl TlsAlpn01CertStore {
    pub(crate) fn new() -> Self {
        Self {
            by_sni: CowMap::new(),
        }
    }

    pub(crate) fn upsert(&self, sni: String, key: Arc<CertifiedKey>) {
        self.by_sni.insert(sni.to_ascii_lowercase(), key);
    }

    pub(crate) fn remove(&self, sni: &str) {
        self.by_sni.remove(&sni.to_ascii_lowercase());
    }

    pub(crate) fn get(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        self.by_sni.get(&sni.to_ascii_lowercase())
    }
}

impl Http01TokenStore {
    pub(crate) fn new() -> Self {
        Self {
            by_token: CowMap::new(),
        }
    }

    pub(crate) fn insert(&self, token: String, key_auth: String) {
        self.by_token.insert(token, key_auth);
    }

    pub(crate) fn remove(&self, token: &str) {
        self.by_token.remove(token);
    }

    pub(crate) fn get(&self, token: &str) -> Option<String> {
        self.by_token.get(token)
    }
}
