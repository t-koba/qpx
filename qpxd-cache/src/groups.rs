use std::collections::{HashMap, HashSet};

use anyhow::{Result, anyhow};
use qpx_core::http_message::{Headers as OwnedHeaders, OrdinaryHeaderName};
use qpx_http::structured_fields::{BareItem, Item, ListEntry, parse_ordinary_list_fields};

use crate::store::commit::{self, CommitGuard};
use crate::types::CacheBackend;

pub(crate) const CACHE_GROUPS: &str = "cache-groups";
pub(crate) const CACHE_GROUP_INVALIDATION: &str = "cache-group-invalidation";
// 256 buckets keep per-write member lists small while a sparse bitmap avoids
// reading empty buckets on the invalidation path.
const INDEX_SHARDS: usize = 256;
const DIRECTORY_HEX_LEN: usize = INDEX_SHARDS / 4;

/// Parses an RFC 9875 field into an unordered set of distinct String labels.
/// Returns `None` if the field is absent or the combined list is invalid,
/// including any member other than a String item. Item parameters are ignored.
pub(crate) fn parse_group_labels(headers: &OwnedHeaders, field: &str) -> Option<HashSet<String>> {
    let Ok(name) = OrdinaryHeaderName::try_from(field) else {
        return None;
    };
    parse_ordinary_list_fields(headers, &name)
        .ok()??
        .into_iter()
        .map(|entry| match entry {
            ListEntry::Item(Item {
                bare_item: BareItem::String(label),
                ..
            }) => Some(label.into()),
            _ => None,
        })
        .collect()
}

/// Holds origin-scoped group leases in a deterministic order. Writers retain
/// these until their variant index is published; invalidators retain them until
/// matching variants have been retired.
pub(crate) struct GroupLocks {
    entries: Vec<LockedGroup>,
}

struct LockedGroup {
    label: String,
    base_key: String,
    guard: CommitGuard,
}

pub(crate) async fn lock_groups(
    backend: &dyn CacheBackend,
    namespace: &str,
    scheme: &str,
    authority: &str,
    labels: &HashSet<String>,
) -> Result<GroupLocks> {
    let mut groups: Vec<_> = labels
        .iter()
        .map(|label| {
            let base_key = group_index_base_key(scheme, authority, label);
            let lock_key = format!("{base_key}:lock");
            (lock_key, base_key, label.clone())
        })
        .collect();
    groups.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    groups.dedup_by(|a, b| a.1 == b.1);

    let mut entries = Vec::with_capacity(groups.len());
    for (lock_key, base_key, label) in groups {
        let guard = commit::lock(backend, namespace, &lock_key).await?;
        entries.push(LockedGroup {
            label,
            base_key,
            guard,
        });
    }
    Ok(GroupLocks { entries })
}

pub(crate) async fn remove_memberships(
    backend: &dyn CacheBackend,
    namespace: &str,
    scheme: &str,
    authority: &str,
    memberships: Vec<(String, HashSet<String>)>,
) -> Result<()> {
    let labels: HashSet<_> = memberships
        .iter()
        .flat_map(|(_, labels)| labels.iter().cloned())
        .collect();
    if labels.is_empty() {
        return Ok(());
    }
    let locks = lock_groups(backend, namespace, scheme, authority, &labels).await?;
    let mut first_error = None;
    for (variant_key, labels) in memberships {
        if let Err(error) = locks
            .remove_member(
                backend,
                namespace,
                &labels,
                &variant_key,
                crate::util::now_millis(),
            )
            .await
        {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

#[derive(serde::Deserialize, serde::Serialize)]
struct GroupIndex {
    members: Vec<GroupMember>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct GroupMember {
    variant_key: String,
    expires_at_ms: u64,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct GroupDirectory {
    bitmap: String,
    expires_at_ms: u64,
}

impl GroupDirectory {
    fn validate(&self) -> Result<()> {
        if self.bitmap.len() != DIRECTORY_HEX_LEN {
            return Err(anyhow!("invalid cache group directory bitmap length"));
        }
        for digit in self.bitmap.bytes() {
            hex_nibble(digit)?;
        }
        Ok(())
    }

    fn empty() -> Self {
        Self {
            bitmap: "0".repeat(DIRECTORY_HEX_LEN),
            expires_at_ms: 0,
        }
    }

    fn reset_if_expired(&mut self, now_ms: u64) {
        if self.expires_at_ms <= now_ms {
            self.bitmap = "0".repeat(DIRECTORY_HEX_LEN);
            self.expires_at_ms = 0;
        }
    }

    fn set_shard(&mut self, shard: usize) -> Result<()> {
        self.validate()?;
        let digit_index = shard / 4;
        let bit_index = shard % 4;
        let mut digits = self.bitmap.as_bytes().to_vec();
        let Some(digit) = digits.get_mut(digit_index) else {
            return Err(anyhow!("cache group directory shard is out of range"));
        };
        let value = hex_nibble(*digit)? | (1 << bit_index);
        *digit = b"0123456789abcdef"[usize::from(value)];
        self.bitmap = String::from_utf8(digits)?;
        Ok(())
    }

    fn clear_shard(&mut self, shard: usize) -> Result<()> {
        self.validate()?;
        let digit_index = shard / 4;
        let bit_index = shard % 4;
        let mut digits = self.bitmap.as_bytes().to_vec();
        let Some(digit) = digits.get_mut(digit_index) else {
            return Err(anyhow!("cache group directory shard is out of range"));
        };
        let value = hex_nibble(*digit)? & !(1 << bit_index);
        *digit = b"0123456789abcdef"[usize::from(value)];
        self.bitmap = String::from_utf8(digits)?;
        Ok(())
    }

    fn is_empty(&self) -> Result<bool> {
        self.validate()?;
        self.bitmap
            .bytes()
            .map(hex_nibble)
            .try_fold(true, |empty, digit| Ok(empty && digit? == 0))
    }

    fn active_shards(&self) -> Result<Vec<usize>> {
        self.validate()?;
        let mut shards = Vec::new();
        for (digit_index, digit) in self.bitmap.bytes().enumerate() {
            let value = hex_nibble(digit)?;
            for bit in 0..4 {
                if value & (1 << bit) != 0 {
                    shards.push(digit_index * 4 + bit);
                }
            }
        }
        Ok(shards)
    }
}

fn hex_nibble(value: u8) -> Result<u8> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(anyhow!("invalid cache group directory bitmap")),
    }
}

impl GroupLocks {
    /// Adds an immutable stored-response generation to each response group.
    /// The variant key is published before the primary variant index, while
    /// group leases are held, so invalidation cannot miss an overlapping write.
    pub(crate) async fn add_member(
        &self,
        backend: &dyn CacheBackend,
        namespace: &str,
        labels: &HashSet<String>,
        variant_key: &str,
        ttl_secs: u64,
        now_ms: u64,
    ) -> Result<()> {
        let shard = member_shard(variant_key);
        let expires_at_ms = now_ms.saturating_add(ttl_secs.saturating_mul(1_000));
        for entry in &self.entries {
            if !labels.contains(&entry.label) {
                continue;
            }
            let storage_key = group_shard_key(&entry.base_key, shard);
            let mut index = load_group_index(backend, namespace, &storage_key).await?;
            index.members.retain(|member| {
                member.expires_at_ms > now_ms && member.variant_key != variant_key
            });
            index.members.push(GroupMember {
                variant_key: variant_key.to_string(),
                expires_at_ms,
            });
            store_group_index(
                backend,
                namespace,
                &storage_key,
                &entry.guard,
                &index,
                now_ms,
            )
            .await?;
            let directory_key = group_directory_key(&entry.base_key);
            let mut directory = load_group_directory(backend, namespace, &directory_key).await?;
            directory.reset_if_expired(now_ms);
            directory.set_shard(shard)?;
            directory.expires_at_ms = directory.expires_at_ms.max(expires_at_ms);
            store_group_directory(
                backend,
                namespace,
                &directory_key,
                &entry.guard,
                &directory,
                now_ms,
            )
            .await?;
        }
        Ok(())
    }

    pub(crate) async fn remove_member(
        &self,
        backend: &dyn CacheBackend,
        namespace: &str,
        labels: &HashSet<String>,
        variant_key: &str,
        now_ms: u64,
    ) -> Result<()> {
        let shard = member_shard(variant_key);
        for entry in &self.entries {
            if !labels.contains(&entry.label) {
                continue;
            }
            let storage_key = group_shard_key(&entry.base_key, shard);
            let mut index = load_group_index(backend, namespace, &storage_key).await?;
            index.members.retain(|member| {
                member.expires_at_ms > now_ms && member.variant_key != variant_key
            });
            store_group_index(
                backend,
                namespace,
                &storage_key,
                &entry.guard,
                &index,
                now_ms,
            )
            .await?;
            if index.members.is_empty() {
                let directory_key = group_directory_key(&entry.base_key);
                let mut directory =
                    load_group_directory(backend, namespace, &directory_key).await?;
                directory.clear_shard(shard)?;
                store_group_directory(
                    backend,
                    namespace,
                    &directory_key,
                    &entry.guard,
                    &directory,
                    now_ms,
                )
                .await?;
            }
        }
        Ok(())
    }

    /// Returns unexpired exact response generations associated with each
    /// locked group. The map's values preserve which response groups matched.
    pub(crate) async fn members(
        &self,
        backend: &dyn CacheBackend,
        namespace: &str,
        labels: &HashSet<String>,
        now_ms: u64,
    ) -> Result<HashMap<String, HashSet<String>>> {
        let groups: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| labels.contains(&entry.label))
            .collect();
        let directory_keys: Vec<_> = groups
            .iter()
            .map(|entry| group_directory_key(&entry.base_key))
            .collect();
        let directories = backend.get_many(namespace, &directory_keys).await?;
        if directories.len() != groups.len() {
            return Err(anyhow!(
                "cache backend returned {} group directories for {} keys",
                directories.len(),
                groups.len()
            ));
        }
        let mut requested = Vec::new();
        for (entry, raw) in groups.into_iter().zip(directories) {
            let Some(raw) = raw else { continue };
            let directory: GroupDirectory = serde_json::from_slice(&raw)
                .map_err(|err| anyhow!("invalid cache group directory: {err}"))?;
            if directory.expires_at_ms <= now_ms {
                continue;
            }
            for shard in directory.active_shards()? {
                requested.push((
                    entry.label.as_str(),
                    group_shard_key(&entry.base_key, shard),
                ));
            }
        }
        if requested.is_empty() {
            return Ok(HashMap::new());
        }
        let keys: Vec<_> = requested.iter().map(|(_, key)| key.clone()).collect();
        let values = backend.get_many(namespace, &keys).await?;
        if values.len() != requested.len() {
            return Err(anyhow!(
                "cache backend returned {} group indexes for {} keys",
                values.len(),
                requested.len()
            ));
        }
        let mut members: HashMap<String, HashSet<String>> = HashMap::new();
        for ((label, key), raw) in requested.into_iter().zip(values) {
            let Some(raw) = raw else { continue };
            let index: GroupIndex = serde_json::from_slice(&raw)
                .map_err(|err| anyhow!("invalid cache group index {key}: {err}"))?;
            for member in index.members {
                if member.expires_at_ms > now_ms {
                    members
                        .entry(member.variant_key)
                        .or_default()
                        .insert(label.to_string());
                }
            }
        }
        Ok(members)
    }
}

fn group_directory_key(base_key: &str) -> String {
    format!("{base_key}:dir")
}

async fn load_group_directory(
    backend: &dyn CacheBackend,
    namespace: &str,
    key: &str,
) -> Result<GroupDirectory> {
    match backend.get(namespace, key).await? {
        Some(raw) => serde_json::from_slice(&raw)
            .map_err(|err| anyhow!("invalid cache group directory {key}: {err}")),
        None => Ok(GroupDirectory::empty()),
    }
}

async fn store_group_directory(
    backend: &dyn CacheBackend,
    namespace: &str,
    key: &str,
    guard: &CommitGuard,
    directory: &GroupDirectory,
    now_ms: u64,
) -> Result<()> {
    let (token, fence_key) = guard.fence();
    guard.validate().await?;
    if directory.expires_at_ms <= now_ms || directory.is_empty()? {
        backend
            .delete_fenced(namespace, key, token, fence_key)
            .await?;
    } else {
        let ttl_secs = directory
            .expires_at_ms
            .saturating_sub(now_ms)
            .saturating_add(999)
            .checked_div(1_000)
            .unwrap_or(0)
            .max(1);
        backend
            .put_fenced(
                namespace,
                key,
                &serde_json::to_vec(directory)?,
                ttl_secs,
                token,
                fence_key,
            )
            .await?;
    }
    guard.validate().await
}

async fn load_group_index(
    backend: &dyn CacheBackend,
    namespace: &str,
    key: &str,
) -> Result<GroupIndex> {
    match backend.get(namespace, key).await? {
        Some(raw) => serde_json::from_slice(&raw)
            .map_err(|err| anyhow!("invalid cache group index {key}: {err}")),
        None => Ok(GroupIndex {
            members: Vec::new(),
        }),
    }
}

async fn store_group_index(
    backend: &dyn CacheBackend,
    namespace: &str,
    key: &str,
    guard: &CommitGuard,
    index: &GroupIndex,
    now_ms: u64,
) -> Result<()> {
    let (token, fence_key) = guard.fence();
    guard.validate().await?;
    if index.members.is_empty() {
        backend
            .delete_fenced(namespace, key, token, fence_key)
            .await?;
    } else {
        let expires_at_ms = index
            .members
            .iter()
            .map(|member| member.expires_at_ms)
            .max()
            .unwrap_or(now_ms);
        let ttl_secs = expires_at_ms
            .saturating_sub(now_ms)
            .saturating_add(999)
            .checked_div(1_000)
            .unwrap_or(0)
            .max(1);
        backend
            .put_fenced(
                namespace,
                key,
                &serde_json::to_vec(index)?,
                ttl_secs,
                token,
                fence_key,
            )
            .await?;
    }
    guard.validate().await
}

fn group_index_base_key(scheme: &str, authority: &str, label: &str) -> String {
    let digest = super::hash::sha256_hex_parts(&[
        b"qpx-cache-group-v1\0",
        scheme.as_bytes(),
        b"\0",
        authority.as_bytes(),
        b"\0",
        label.as_bytes(),
    ]);
    format!("qpx:group:{digest}")
}

fn group_shard_key(base_key: &str, shard: usize) -> String {
    format!("{base_key}:s{shard}")
}

fn member_shard(variant_key: &str) -> usize {
    let identity = super::vary::variant_identity(variant_key);
    let digest = super::hash::sha256_hex_parts(&[identity.as_bytes()]);
    u8::from_str_radix(&digest[..2], 16).unwrap_or(0) as usize % INDEX_SHARDS
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn parse(field: &str, lines: &[&str]) -> Option<HashSet<String>> {
        let name = OrdinaryHeaderName::try_from(field).unwrap();
        let mut headers = OwnedHeaders::new();
        for line in lines {
            headers.append(name.clone(), HeaderValue::from_str(line).unwrap());
        }
        parse_group_labels(&headers, field)
    }

    #[test]
    fn absent_field() {
        assert_eq!(parse(CACHE_GROUPS, &[]), None);
    }

    #[test]
    fn parses_one_field_line() {
        assert_eq!(
            parse(CACHE_GROUPS, &[r#""catalog", "product,detail""#]),
            Some(HashSet::from(["catalog".into(), "product,detail".into()]))
        );
    }

    #[test]
    fn combines_field_lines_deduplicating_strings_and_ignoring_parameters() {
        assert_eq!(
            parse(
                CACHE_GROUP_INVALIDATION,
                &[r#""catalog";future=?0"#, r#""catalog";other=7, "offers""#],
            ),
            Some(HashSet::from(["catalog".into(), "offers".into()]))
        );
    }

    #[test]
    fn accepts_more_than_32_labels_of_32_bytes() {
        let labels: Vec<_> = (0..33).map(|i| format!("{i:032}")).collect();
        let line = labels
            .iter()
            .map(|label| format!("\"{label}\""))
            .collect::<Vec<_>>()
            .join(", ");
        assert_eq!(
            parse(CACHE_GROUPS, &[&line]),
            Some(labels.into_iter().collect())
        );
    }

    #[test]
    fn rejects_malformed_list_instead_of_returning_partial_labels() {
        assert_eq!(
            parse(CACHE_GROUPS, &[r#""catalog""#, r#""unterminated"#]),
            None
        );
    }

    #[test]
    fn rejects_non_string_members_instead_of_returning_partial_labels() {
        for member in ["token", "42", r#"%"display""#, r#"("nested")"#] {
            assert_eq!(
                parse(CACHE_GROUP_INVALIDATION, &[r#""catalog""#, member]),
                None,
                "accepted non-String member {member}"
            );
        }
    }

    #[test]
    fn group_index_keys_are_scoped_by_scheme_authority_and_label() {
        assert_ne!(
            group_index_base_key("http", "example.com", "a"),
            group_index_base_key("https", "example.com", "a")
        );
        assert_ne!(
            group_index_base_key("https", "example.com", "a"),
            group_index_base_key("https", "other.example", "a")
        );
        assert_ne!(
            group_index_base_key("https", "example.com", "a"),
            group_index_base_key("https", "example.com", "b")
        );
    }

    #[test]
    fn directory_bitmap_lists_only_populated_shards() {
        let mut directory = GroupDirectory::empty();
        directory.set_shard(0).unwrap();
        directory.set_shard(17).unwrap();
        directory.set_shard(INDEX_SHARDS - 1).unwrap();
        assert_eq!(directory.bitmap.len(), DIRECTORY_HEX_LEN);
        assert_eq!(
            directory.active_shards().unwrap(),
            [0, 17, INDEX_SHARDS - 1]
        );
        directory.clear_shard(17).unwrap();
        assert_eq!(directory.active_shards().unwrap(), [0, INDEX_SHARDS - 1]);
        directory.reset_if_expired(1);
        assert!(directory.active_shards().unwrap().is_empty());
    }

    #[test]
    fn variant_generations_share_their_membership_shard() {
        assert_eq!(
            member_shard("obj:abc:default:generation:one"),
            member_shard("obj:abc:default:generation:two")
        );
    }
}
