use super::*;

/// Opaque historical cache field pairs for persistence.
///
/// Holds textual field names and values with per-name duplicate order and
/// literal Content-Length spellings; non-text values are omitted at capture.
/// The inner pairs never escape: hydration and length reads stay inside the
/// owner. Fixed JSON persistence operations retain the historical array of pairs,
/// so persisted metadata bytes and schema are unchanged. No pairs, maps or
/// message parts are returned, and no caller-supplied serializer or
/// field/value callback receives the framing declarations.
///
/// ```compile_fail,E0616
/// use qpx_core::http_message::CacheFields;
/// let fields = CacheFields::default();
/// let _ = fields.inner;
/// ```
/// ```compile_fail,E0599
/// use qpx_core::http_message::CacheFields;
/// let fields = CacheFields::default();
/// let _: Vec<(String, String)> = fields.into_pairs();
/// ```
/// Generic serde access is deliberately unavailable, including arbitrary
/// caller-supplied serializers and deserializers:
/// ```compile_fail,E0277
/// use qpx_core::http_message::CacheFields;
/// fn require_serialize<T: serde::Serialize>() {}
/// require_serialize::<CacheFields>();
/// ```
/// ```compile_fail,E0277
/// use qpx_core::http_message::CacheFields;
/// fn require_deserialize<T: for<'de> serde::Deserialize<'de>>() {}
/// require_deserialize::<CacheFields>();
/// ```
#[derive(Clone, Default)]
pub struct CacheFields {
    pub(super) inner: Vec<(String, CacheFieldValue)>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub(super) enum CacheFieldValue {
    Text(String),
    Opaque(Vec<u8>),
}

impl CacheFieldValue {
    pub(super) fn capture(value: &HeaderValue, preserve_opaque: bool) -> Option<Self> {
        match value.to_str() {
            Ok(text) => Some(Self::Text(text.to_owned())),
            Err(_) if preserve_opaque => Some(Self::Opaque(value.as_bytes().to_vec())),
            Err(_) => None,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Text(text) => text.as_bytes(),
            Self::Opaque(bytes) => bytes,
        }
    }
}

impl fmt::Debug for CacheFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CacheFields").finish_non_exhaustive()
    }
}

impl CacheFields {
    /// Encode field pairs at the cache persistence boundary. Text retains the
    /// historical JSON string form; selected opaque values are byte arrays.
    pub fn to_cache_json(&self) -> serde_json::Result<String> {
        serde_json::to_string(&self.inner)
    }

    /// Import a JSON field array at the cache persistence boundary.
    /// Stored spelling, order and even invalid fields survive until hydration.
    pub fn from_cache_json(json: &str) -> serde_json::Result<Self> {
        serde_json::from_str(json).map(|inner| Self { inner })
    }

    /// Merge revalidation fields without exporting stored pairs. Predicates see
    /// only lowercase names: one excludes stored fields, the other excludes
    /// updates (e.g. representation labels and Connection-nominated fields).
    /// Content-Length updates are always excluded. Replacements retain stored
    /// spelling and position, and each field's duplicate order is preserved.
    pub fn merge_after_304(
        &self,
        not_modified_headers: &Headers,
        exclude_stored: impl Fn(&str) -> bool,
        exclude_update: impl Fn(&str) -> bool,
    ) -> Self {
        self.merge_after_304_preserving(
            not_modified_headers,
            exclude_stored,
            exclude_update,
            |_| false,
        )
    }

    /// As `merge_after_304`, but also retain opaque values for selected fields.
    pub fn merge_after_304_preserving(
        &self,
        not_modified_headers: &Headers,
        exclude_stored: impl Fn(&str) -> bool,
        exclude_update: impl Fn(&str) -> bool,
        preserve_opaque: impl Fn(&str) -> bool,
    ) -> Self {
        let mut nm = std::collections::HashMap::<String, Vec<CacheFieldValue>>::new();
        for (name, value) in not_modified_headers.inner.iter() {
            let lower = name.as_str().to_ascii_lowercase();
            if lower == "content-length" || exclude_update(lower.as_str()) {
                continue;
            }
            if let Some(value) = CacheFieldValue::capture(value, preserve_opaque(&lower)) {
                nm.entry(lower).or_default().push(value);
            }
        }

        let mut out = Vec::new();
        let mut replaced = std::collections::HashSet::new();
        let mut saw = std::collections::HashSet::new();

        for (name, value) in &self.inner {
            let lower = name.to_ascii_lowercase();
            if exclude_stored(lower.as_str()) {
                continue;
            }
            saw.insert(lower.clone());

            // Excluded 304 fields never reach `nm`, so stored framing labels and
            // other kept fields always survive here unchanged.
            if let Some(values) = nm.get(lower.as_str()) {
                if replaced.insert(lower.clone()) {
                    for v in values {
                        out.push((name.clone(), v.clone()));
                    }
                }
                continue;
            }
            out.push((name.clone(), value.clone()));
        }

        for (name, values) in nm {
            if saw.contains(name.as_str()) {
                continue;
            }
            for v in values {
                out.push((name.clone(), v));
            }
        }

        Self { inner: out }
    }

    /// Rebuild an owner-backed head from stored pairs, preserving
    /// per-name duplicate order and literal Content-Length spellings.
    /// Invalid names or values are skipped, matching historical hydration.
    /// Opaque values appear only for fields selected at capture.
    pub fn hydrate(&self) -> Headers {
        let mut inner = HeaderMap::new();
        for (name, value) in &self.inner {
            let Ok(name) = http::header::HeaderName::from_bytes(name.as_bytes()) else {
                continue;
            };
            let Ok(value) = http::HeaderValue::from_bytes(value.as_bytes()) else {
                continue;
            };
            inner.append(name, value);
        }
        Headers { inner }
    }

    /// Declared length without exposing framing text, matching
    /// `declared_content_length_in_named_values` on the historical pairs.
    pub fn declared_content_length(&self) -> Option<u64> {
        crate::http_content_length::declared_content_length_in_named_values(
            self.inner.iter().filter_map(|(name, value)| match value {
                CacheFieldValue::Text(text) => Some((name, text)),
                CacheFieldValue::Opaque(_) => None,
            }),
        )
        .ok()
        .flatten()
    }
}
