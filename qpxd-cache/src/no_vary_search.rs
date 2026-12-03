//! No-Vary-Search (draft-ietf-httpbis-no-vary-search-11), secondary to exact URI lookup.
use crate::entry::primary_from_variant_key;
use crate::hash::sha256_hex_parts;
use crate::key::normalize_url_authority;
use crate::store::commit::{self, CommitGuard};
use crate::types::{
    CacheBackend, CacheRequestKey, CachedHeaders, CachedResponseEnvelope, MAX_VARIANTS_PER_PRIMARY,
    VariantIndex,
};
use crate::util::now_millis;
use anyhow::{Result, ensure};
use http::header::DATE;
use qpx_core::http_message::{Headers, OrdinaryHeaderName};
use qpx_http::structured_fields::{BareItem, ListEntry, parse_dictionary};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

pub(crate) const NAME: &str = "no-vary-search";
// This is only an acceleration index; larger path state stays exact-URI-only.
const MAX_INDEX_BYTES: usize = 1024 * 1024;

pub(crate) fn field_value(headers: &Headers) -> Option<Vec<u8>> {
    let Ok(name) = OrdinaryHeaderName::try_from(NAME) else {
        return None;
    };
    let mut combined = Vec::new();
    let mut seen = false;
    let mut nonempty = false;
    for value in headers.get_all(&name) {
        if seen {
            combined.extend_from_slice(b", ");
        }
        seen = true;
        let bytes = value.as_bytes();
        nonempty |= bytes.iter().any(|byte| !matches!(byte, b' ' | b'\t'));
        combined.extend_from_slice(bytes);
    }
    nonempty.then_some(combined)
}

#[derive(Default)]
struct Policy {
    ignore_order: bool,
    except: bool,
    names: HashSet<String>,
}

fn without_bom(value: &str) -> String {
    value.strip_prefix('\u{FEFF}').unwrap_or(value).to_owned()
}

impl Policy {
    fn parse(field: &[u8]) -> Option<Self> {
        let dict = parse_dictionary(field).ok()?;
        let mut policy = Self::default();
        if let Some(entry) = dict.get("key-order") {
            let ListEntry::Item(item) = entry else {
                return None;
            };
            let BareItem::Boolean(value) = item.bare_item else {
                return None;
            };
            policy.ignore_order = value;
        }
        let names = match (dict.get("params"), dict.get("except")) {
            (Some(entry), None) => entry,
            (None, Some(entry)) => {
                policy.except = true;
                entry
            }
            (None, None) => return Some(policy),
            (Some(_), Some(_)) => return None,
        };
        let ListEntry::InnerList(names) = names else {
            return None;
        };
        for name in &names.items {
            let BareItem::String(name) = &name.bare_item else {
                return None;
            };
            // No-Vary-Search keys use form-style plus and percent decoding,
            // followed by UTF-8 decoding with replacement and BOM removal.
            let name = name.as_str().replace('+', " ");
            let decoded = percent_encoding::percent_decode_str(&name).decode_utf8_lossy();
            policy.names.insert(without_bom(&decoded));
        }
        Some(policy)
    }

    fn is_default(&self) -> bool {
        !self.ignore_order && !self.except && self.names.is_empty()
    }

    fn simplify(&self, target: &str) -> String {
        let query = target.split_once('?').map(|(_, query)| query);
        if self.is_default() {
            // Section 6 compares raw query components for the default config;
            // a missing query and an explicitly empty query are distinct.
            return query.map_or_else(String::new, |query| format!("?{query}"));
        }
        let mut pairs: Vec<_> = url::form_urlencoded::parse(query.unwrap_or("").as_bytes())
            .map(|(key, value)| (without_bom(&key), without_bom(&value)))
            .filter(|(key, _)| self.names.contains(key) == self.except)
            .collect();
        if self.ignore_order {
            // The draft sorts by UTF-16 code units, stably for duplicate keys.
            pairs.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
        }
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
    }
}

fn path(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

fn valid_uri_path(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
            continue;
        }
        if !bytes[i].is_ascii_alphanumeric()
            && !matches!(
                bytes[i],
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
            )
        {
            return false;
        }
        i += 1;
    }
    true
}

// Draft-11 compares parsed URL path components, not raw request-target bytes.
// Keep malformed/non-HTTP paths exact-only so URL-parser recovery never widens
// equivalence beyond the URI syntax accepted for NVS matching.
fn comparison_path(key: &CacheRequestKey) -> String {
    let raw_path = path(&key.path_and_query);
    if !matches!(key.scheme.as_ref(), "http" | "https") || !valid_uri_path(raw_path) {
        return raw_path.to_owned();
    }
    let Some(url) = key.absolute_url() else {
        return raw_path.to_owned();
    };
    if url.fragment().is_some()
        || url.scheme() != key.scheme.as_ref()
        || normalize_url_authority(&url).as_deref() != Some(key.authority.as_ref())
    {
        return raw_path.to_owned();
    }
    url.path().to_owned()
}

pub(crate) fn index_key(key: &CacheRequestKey) -> String {
    let comparison_path = comparison_path(key);
    let digest = sha256_hex_parts(&[
        key.scheme.as_bytes(),
        b"\0",
        key.authority.as_bytes(),
        b"\0",
        comparison_path.as_bytes(),
    ]);
    format!("nvs:{digest}")
}

#[derive(Serialize, Deserialize)]
struct Member {
    variant: String,
    target: String,
    method: String,
    field: Vec<u8>,
    date: i64,
    expires: u64,
}

fn date(headers: &CachedHeaders, stored_at: u64) -> i64 {
    headers
        .get(DATE)
        .and_then(|value| httpdate::parse_http_date(value.to_str().ok()?).ok())
        .map_or((stored_at / 1000) as i64, |date| {
            match date.duration_since(UNIX_EPOCH) {
                Ok(duration) => duration.as_secs() as i64,
                Err(error) => -(error.duration().as_secs() as i64),
            }
        })
}

pub(crate) struct PendingMember {
    member: Member,
    ttl: u64,
}

impl PendingMember {
    pub(crate) fn new(
        key: &CacheRequestKey,
        variant: &str,
        headers: &CachedHeaders,
        stored_at: u64,
        ttl: u64,
    ) -> Option<Self> {
        Some(Self {
            member: Member {
                field: headers.no_vary_search()?,
                date: date(headers, stored_at),
                variant: variant.to_owned(),
                target: key.path_and_query.to_string(),
                method: key.method.to_string(),
                expires: 0,
            },
            ttl,
        })
    }

    fn expires_at(&self, now: u64) -> u64 {
        now.saturating_add(self.ttl.saturating_mul(1000))
    }

    pub(crate) fn set_variant(&mut self, variant: &str) {
        self.member.variant = variant.to_owned();
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Index {
    members: Vec<Member>,
    by_url: HashMap<String, Vec<usize>>,
    // If a mutation was interrupted or the bound dropped still-live policy
    // information, no query may be reused until those responses age out.
    blocked_until: u64,
}

impl Index {
    fn decode(raw: &[u8]) -> Result<Self> {
        ensure!(
            raw.len() <= MAX_INDEX_BYTES,
            "oversized No-Vary-Search index"
        );
        let index: Self = serde_json::from_slice(raw)?;
        ensure!(
            index.members.len() <= MAX_VARIANTS_PER_PRIMARY
                && index.by_url.len() <= index.members.len(),
            "oversized No-Vary-Search index"
        );
        let mut referenced = HashSet::with_capacity(index.members.len());
        for bucket in index.by_url.values() {
            ensure!(bucket.len() <= MAX_VARIANTS_PER_PRIMARY);
            for member in bucket {
                ensure!(*member < index.members.len() && referenced.insert(*member));
            }
        }
        Ok(index)
    }

    fn latest(&self, now: u64) -> Option<(usize, &Member)> {
        self.members
            .iter()
            .enumerate()
            .filter(|(_, member)| member.expires > now)
            .max_by_key(|(_, member)| member.date)
    }

    fn buckets(&self, policy: &Policy, now: u64) -> HashMap<String, Vec<usize>> {
        let mut buckets: HashMap<_, Vec<_>> = HashMap::new();
        for (i, member) in self
            .members
            .iter()
            .enumerate()
            .filter(|(_, member)| member.expires > now)
        {
            buckets
                .entry(sha256_hex_parts(&[policy
                    .simplify(&member.target)
                    .as_bytes()]))
                .or_default()
                .push(i);
        }
        buckets
    }

    fn expiry(&self) -> u64 {
        self.members
            .iter()
            .map(|member| member.expires)
            .max()
            .unwrap_or_default()
            .max(self.blocked_until)
    }
}

/// Writers hold group -> primary -> path. A single path record is both the
/// policy history and simplified-URL index, so readers never combine epochs.
/// Before publishing a *new* policy to the primary, install an exact-only
/// marker. A cancelled or uncertain publication leaves the marker in place.
pub(crate) struct Update<'a> {
    backend: &'a dyn CacheBackend,
    namespace: &'a str,
    key: String,
    primary: &'a CommitGuard,
    guard: Option<CommitGuard>,
    index: Index,
}

impl<'a> Update<'a> {
    pub(crate) async fn begin(
        backend: &'a dyn CacheBackend,
        namespace: &'a str,
        primary: &'a CommitGuard,
        key: Option<&str>,
        pending: Option<&PendingMember>,
    ) -> Result<Option<Self>> {
        let Some(key) = key else { return Ok(None) };
        let guard = commit::lock_index(backend, namespace, key, primary).await?;
        let raw = backend.get(namespace, key).await?;
        let index = match raw {
            None => Index::default(),
            Some(raw) => match Index::decode(&raw) {
                Ok(index) => index,
                Err(error) => {
                    tracing::warn!(
                        ?error,
                        "No-Vary-Search index unavailable; keeping exact-only lookup"
                    );
                    if let Some(guard) = guard {
                        guard.release().await?;
                    }
                    return Ok(None);
                }
            },
        };
        let update = Self {
            backend,
            namespace,
            key: key.to_owned(),
            primary,
            guard,
            index,
        };
        if let Some(member) = pending {
            // Keep the old horizon in the in-memory snapshot. On a successful
            // commit the final write restores it, replacing this marker.
            let marker = Index {
                blocked_until: update.index.expiry().max(member.expires_at(now_millis())),
                ..Index::default()
            };
            update.write(&marker).await?;
        }
        Ok(Some(update))
    }

    async fn write(&self, index: &Index) -> Result<()> {
        self.primary.validate().await?;
        if let Some(guard) = self.guard.as_ref() {
            guard.validate().await?;
        }
        let (token, fence_key) = self.guard.as_ref().unwrap_or(self.primary).fence();
        let ttl = index.expiry().saturating_sub(now_millis()).div_ceil(1000);
        if ttl == 0 {
            self.backend
                .delete_fenced(self.namespace, &self.key, token, fence_key)
                .await
        } else {
            let raw = serde_json::to_vec(index)?;
            ensure!(
                raw.len() <= MAX_INDEX_BYTES,
                "oversized No-Vary-Search index"
            );
            self.backend
                .put_fenced(self.namespace, &self.key, &raw, ttl, token, fence_key)
                .await
        }
    }

    /// Retain only published generations for the changing primary; optionally
    /// replace one generation's policy (304) or add the new generation.
    pub(crate) async fn finish(
        mut self,
        primary: &str,
        live: &[String],
        replaced: Option<&str>,
        member: Option<PendingMember>,
    ) -> Result<()> {
        let now = now_millis();
        let before = self.index.members.len();
        self.index.members.retain(|row| {
            row.expires > now
                && (primary_from_variant_key(&row.variant) != Some(primary)
                    || (replaced != Some(row.variant.as_str()) && live.contains(&row.variant)))
        });
        if let Some(mut member) = member {
            member.member.expires = member.expires_at(now);
            if self.index.members.len() == MAX_VARIANTS_PER_PRIMARY {
                let retired = self.index.members.remove(0);
                self.index.blocked_until = self.index.blocked_until.max(retired.expires);
            }
            self.index.members.push(member.member);
        } else if before == self.index.members.len() {
            return self.release().await;
        }
        self.index.by_url = self
            .index
            .latest(now)
            .and_then(|(_, member)| Policy::parse(&member.field))
            .map(|policy| self.index.buckets(&policy, now))
            .unwrap_or_default();
        self.write(&self.index).await?;
        self.release().await
    }

    async fn release(self) -> Result<()> {
        if let Some(guard) = self.guard {
            guard.release().await?;
        }
        Ok(())
    }
}

pub(crate) type Candidate = (CacheRequestKey, String, Arc<CachedResponseEnvelope>);

pub(crate) async fn candidates(
    backend: &dyn CacheBackend,
    namespace: &str,
    target: &CacheRequestKey,
) -> Result<Vec<Candidate>> {
    let path_key = index_key(target);
    let Some(raw) = backend.get(namespace, &path_key).await? else {
        return Ok(Vec::new());
    };
    let index = Index::decode(&raw)?;
    let now = now_millis();
    if index.blocked_until > now {
        return Ok(Vec::new());
    }
    let Some((latest_i, latest)) = index.latest(now) else {
        return Ok(Vec::new());
    };
    let Some(policy) = Policy::parse(&latest.field) else {
        return Ok(Vec::new());
    };
    let target_path = comparison_path(target);
    let target_query = policy.simplify(&target.path_and_query);
    let simplified = sha256_hex_parts(&[target_query.as_bytes()]);
    let newest_other_date = index
        .members
        .iter()
        .filter(|member| member.expires > now && member.field != latest.field)
        .map(|member| member.date)
        .max();
    // An expired latest policy can change grouping without a write. Rebuild
    // just this bounded record in memory in that case.
    let rebuilt;
    let buckets = if index.latest(0).is_some_and(|(i, _)| i == latest_i) {
        &index.by_url
    } else {
        rebuilt = index.buckets(&policy, now);
        &rebuilt
    };
    let Some(bucket) = buckets.get(&simplified) else {
        return Ok(Vec::new());
    };
    ensure!(
        bucket.len() <= MAX_VARIANTS_PER_PRIMARY,
        "oversized No-Vary-Search bucket"
    );
    let mut possible = Vec::new();
    for i in bucket {
        let Some(row) = index.members.get(*i) else {
            return Ok(Vec::new());
        };
        if row.expires <= now
            || row.target == *target.path_and_query
            || !(row.method == *target.method
                || (target.method.as_ref() == "HEAD" && row.method == "GET"))
            || (if row.field == latest.field {
                newest_other_date
            } else {
                Some(latest.date)
            })
            .is_some_and(|date| date > row.date)
        {
            continue;
        }
        let key = CacheRequestKey::from_parts(
            Arc::from(row.method.as_str()),
            target.scheme.clone(),
            target.authority.clone(),
            Arc::from(row.target.as_str()),
        );
        if comparison_path(&key) != target_path {
            continue;
        }
        if row.field == latest.field {
            // The bucket used this very policy, including duplicate order.
            if policy.simplify(&row.target) != target_query {
                continue;
            }
        } else {
            let Some(own) = Policy::parse(&row.field) else {
                continue;
            };
            if own.simplify(&row.target) != own.simplify(&target.path_and_query) {
                continue;
            }
        }
        if primary_from_variant_key(&row.variant) != Some(key.primary_hash_arc().as_ref()) {
            return Ok(Vec::new());
        }
        possible.push((key, row));
    }
    if possible.is_empty() {
        return Ok(Vec::new());
    }
    // Prefer the requested method to HEAD's GET fallback, then newest Date.
    possible.sort_by_key(|(key, row)| (key.method != target.method, std::cmp::Reverse(row.date)));
    let keys: Vec<_> = possible
        .iter()
        .map(|(_, row)| row.variant.clone())
        .collect();
    let metadata = backend
        .get_decoded_response_metadata_many(namespace, &keys)
        .await?;
    ensure!(
        metadata.len() == keys.len(),
        "cache returned an incomplete No-Vary-Search candidate batch"
    );
    // Immutable generations can outlive publication for active readers. Only
    // the exact primary index proves the underlying generation is still live.
    let mut primary_keys: Vec<_> = possible
        .iter()
        .map(|(key, _)| key.primary_index_storage_key_arc().to_string())
        .collect();
    primary_keys.sort_unstable();
    primary_keys.dedup();
    let indexes = backend.get_many(namespace, &primary_keys).await?;
    ensure!(
        indexes.len() == primary_keys.len(),
        "incomplete No-Vary-Search primary batch"
    );
    let mut primaries = HashMap::new();
    for (key, raw) in primary_keys.into_iter().zip(indexes) {
        if let Some(raw) = raw {
            let index: VariantIndex = serde_json::from_slice(&raw)?;
            if index.search_path.as_deref() == Some(&path_key) {
                primaries.insert(key, index.variants);
            }
        }
    }
    let mut candidates = Vec::new();
    for ((key, row), envelope) in possible.into_iter().zip(metadata) {
        let Some(envelope) = envelope else { continue };
        if !primaries
            .get(key.primary_index_storage_key_arc().as_ref())
            .is_some_and(|variants| variants.contains(&row.variant))
        {
            continue;
        }
        if envelope.headers.no_vary_search().as_ref() != Some(&row.field)
            || date(&envelope.headers, envelope.stored_at_ms) != row.date
        {
            // A live generation disagrees with the path's policy history.
            // Its actual field could conflict with another candidate as well.
            return Ok(Vec::new());
        }
        candidates.push((key, row.variant.clone(), envelope));
    }
    // Fail closed if any writer changed the path record while candidates were
    // being checked. This is also the lookup's policy linearization point.
    if !candidates.is_empty() && backend.get(namespace, &path_key).await?.as_ref() != Some(&raw) {
        candidates.clear();
    }
    Ok(candidates)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_field_lines_do_not_create_a_policy() {
        let mut headers = Headers::new();
        let name = OrdinaryHeaderName::try_from(NAME).unwrap();
        headers.append(name.clone(), http::HeaderValue::from_bytes(b" \t").unwrap());
        headers.append(name.clone(), http::HeaderValue::from_static(""));
        assert_eq!(field_value(&headers), None);

        headers.append(name, http::HeaderValue::from_static("params=(\"ref\")"));
        assert!(Policy::parse(&field_value(&headers).unwrap()).is_none());
    }

    #[test]
    fn comparison_path_uses_whatwg_dot_segments_only_for_valid_http_paths() {
        let key = |target: &str| {
            CacheRequestKey::from_normalized_parts(
                "GET",
                "https",
                "example.com".into(),
                target.into(),
            )
        };
        assert_eq!(comparison_path(&key("/a/../b?x=1")), "/b");
        assert_eq!(comparison_path(&key("/%2e%2e/b?x=1")), "/b");
        assert_eq!(comparison_path(&key("/%61?x=1")), "/%61");
        assert_eq!(comparison_path(&key("/a//b?x=1")), "/a//b");
        assert_eq!(comparison_path(&key("/bad%2G/path?x=1")), "/bad%2G/path");
        assert_eq!(comparison_path(&key("/back\\slash?x=1")), "/back\\slash");
    }

    #[test]
    fn strict_dictionary_and_decoded_form_names_preserve_duplicate_order() {
        for invalid in [
            "params",
            "params=?0",
            "params=(thing)",
            "except=\"x\"",
            "key-order=1",
            "key-order=(?1)",
            "params=(), except=()",
            "Params=()",
            "params=(\"x\"),",
            "params=(\"x\") broken=",
            "unknown=(",
        ] {
            assert!(Policy::parse(invalid.as_bytes()).is_none(), "{invalid}");
        }
        let replacement = Policy::parse(br#"params=("%FF")"#).unwrap();
        assert!(replacement.names.contains("\u{FFFD}"));
        assert_eq!(
            replacement.simplify("/p?%FF=ignored&keep=%FF"),
            "keep=%EF%BF%BD"
        );
        let ignore =
            Policy::parse(br#"params=("a+b" "%C3%A9" "%EF%BB%BFz" "%2B"), key-order, future=@0"#)
                .unwrap();
        assert_eq!(
            ignore.simplify("/p?b=0&a=1&a+b=old&%C3%A9=old&a=2&%EF%BB%BFz=x&%2B=x"),
            "a=1&a=2&b=0"
        );
        assert_ne!(
            ignore.simplify("/p?a=1&a=2&b=0"),
            ignore.simplify("/p?a=2&b=0&a=1")
        );
        assert_eq!(ignore.simplify("/p?z=keep&&blank"), "blank=");
        assert_eq!(
            ignore.simplify("/p?%EF%BB%BFz=x"),
            ignore.simplify("/p?z=x")
        );
        let key_order = Policy::parse(b"key-order").unwrap();
        assert_eq!(
            key_order.simplify("/p?%EE%80%80=private&%F0%90%80%80=first"),
            "%F0%90%80%80=first&%EE%80%80=private"
        );
        assert_eq!(
            key_order.simplify("/p?a=%FF"),
            key_order.simplify("/p?a=%EF%BF%BD")
        );
        for default in ["params=()", "key-order=?0", "params=(), key-order=?0"] {
            let policy = Policy::parse(default.as_bytes()).unwrap();
            assert!(policy.is_default());
            assert_ne!(policy.simplify("/p"), policy.simplify("/p?"));
            assert_ne!(policy.simplify("/p?a=%61"), policy.simplify("/p?a=a"));
            assert_ne!(policy.simplify("/p?a=1&b=2"), policy.simplify("/p?b=2&a=1"));
        }
        let except = Policy::parse(br#"except=("a" "b"), key-order, key-order=?0"#).unwrap();
        assert_eq!(except.simplify("/p?b=%20&v=ignore&a=1&a=2"), "b=+&a=1&a=2");
        assert_ne!(
            except.simplify("/p?b=+&a=1&a=2"),
            except.simplify("/p?a=1&a=2&b=+")
        );
    }

    #[tokio::test]
    async fn oversized_path_state_stays_exact_only_and_releases_its_lock() {
        let backend = crate::tests::MockBackend::new();
        let target = CacheRequestKey::from_normalized_parts(
            "GET",
            "https",
            "test.example".into(),
            "/p?new".into(),
        );
        let primary = target.primary_hash();
        let key = index_key(&target);
        let guard = commit::lock(&backend, "ns", &primary).await.unwrap();
        let raw = vec![b'x'; MAX_INDEX_BYTES + 1];
        backend.put("ns", &key, &raw, 60).await.unwrap();
        assert!(
            Update::begin(&backend, "ns", &guard, Some(&key), None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                Update::begin(&backend, "ns", &guard, Some(&key), None),
            )
            .await
            .expect("path lease released")
            .unwrap()
            .is_none()
        );
        assert_eq!(
            backend
                .get("ns", &key)
                .await
                .unwrap()
                .map(|bytes| bytes.to_vec()),
            Some(raw)
        );
        guard.release().await.unwrap();
    }

    #[tokio::test]
    async fn capacity_drops_no_live_conflict_silently_and_expired_rows_are_pruned() {
        let backend = crate::tests::MockBackend::new();
        let target = CacheRequestKey::from_normalized_parts(
            "GET",
            "https",
            "test.example".into(),
            "/p?new".into(),
        );
        let primary = target.primary_hash();
        let key = index_key(&target);
        let guard = commit::lock(&backend, "ns", &primary).await.unwrap();
        let now = now_millis();
        let old_expiry = now + 20_000;
        let row = |i| Member {
            variant: format!("obj:old-{i}:default"),
            target: format!("/p?id={i}"),
            method: "GET".into(),
            field: b"except=()".to_vec(),
            date: 0,
            expires: old_expiry,
        };
        let full = Index {
            members: (0..MAX_VARIANTS_PER_PRIMARY).map(row).collect(),
            ..Index::default()
        };
        backend
            .put("ns", &key, &serde_json::to_vec(&full).unwrap(), 20)
            .await
            .unwrap();
        let new = PendingMember {
            member: row(MAX_VARIANTS_PER_PRIMARY),
            ttl: 60,
        };
        let update = Update::begin(&backend, "ns", &guard, Some(&key), Some(&new))
            .await
            .unwrap()
            .unwrap();
        update.finish(&primary, &[], None, Some(new)).await.unwrap();
        let mut index = Index::decode(&backend.get("ns", &key).await.unwrap().unwrap()).unwrap();
        assert_eq!(index.members.len(), MAX_VARIANTS_PER_PRIMARY);
        assert_eq!(index.blocked_until, old_expiry);
        assert!(
            candidates(&backend, "ns", &target)
                .await
                .unwrap()
                .is_empty()
        );
        for row in &mut index.members[..MAX_VARIANTS_PER_PRIMARY - 1] {
            row.expires = now - 1;
        }
        backend
            .put("ns", &key, &serde_json::to_vec(&index).unwrap(), 60)
            .await
            .unwrap();
        let update = Update::begin(&backend, "ns", &guard, Some(&key), None)
            .await
            .unwrap()
            .unwrap();
        update.finish(&primary, &[], None, None).await.unwrap();
        let index = Index::decode(&backend.get("ns", &key).await.unwrap().unwrap()).unwrap();
        assert_eq!(index.members.len(), 1);
        assert_eq!(index.by_url.values().flatten().count(), 1);
    }
}
