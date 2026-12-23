use super::*;

impl OrdinaryHeaderMut for Headers {
    fn ordinary_values<'a>(
        &'a self,
        name: &OrdinaryHeaderName,
    ) -> impl Iterator<Item = &'a HeaderValue> {
        self.get_all(name)
    }
    fn ordinary_insert(&mut self, name: OrdinaryHeaderName, value: HeaderValue) {
        self.insert(name, value);
    }
    fn ordinary_append(&mut self, name: OrdinaryHeaderName, value: HeaderValue) {
        self.append(name, value);
    }
    fn ordinary_remove(&mut self, name: &OrdinaryHeaderName) {
        self.remove(name);
    }
    fn ordinary_reserve(&mut self, additional: usize) {
        self.inner.reserve(additional);
    }
}

/// An owner-scoped header view with redacted Content-Length diagnostics.
///
/// This wraps the closed [`HeaderView`] policy API for [`Headers`] only. Predicate
/// matching (`matches`) is unchanged for every field, including Content-Length,
/// except for Cookie in the explicit request policy view.
/// Ordinary-field `trace` diagnostics report the first matching textual
/// value, except for Cookie in the request policy view. Content-Length `trace` diagnostics never report text: `actual` is always
/// `None` while `matched` reports the same predicate result the wrapped view
/// computed, matched case-insensitively on the field name. `joined_text` stays
/// unrepresentable for Content-Length and `vary_selector` remains the literal
/// opaque encoding.
///
/// There is no raw-map escape and no conversion back to [`HeaderView`]:
/// ```compile_fail,E0616
/// use qpx_core::http_message::OwnedHeaderView;
/// let view = qpx_core::http_message::Headers::new().view();
/// let _ = view.inner;
/// ```
/// ```compile_fail,E0277
/// use qpx_core::http_message::Headers;
/// fn raw<T: AsRef<http::HeaderMap>>(_: &T) {}
/// raw(&Headers::new().view());
/// ```
/// ```compile_fail,E0277
/// use qpx_core::http_message::Headers;
/// fn raw<T: std::ops::Deref<Target = http::HeaderMap>>(_: &T) {}
/// raw(&Headers::new().view());
/// ```
/// ```compile_fail,E0599
/// use qpx_core::http_message::Headers;
/// let view = Headers::new().view();
/// let _ = view.into_header_view();
/// ```
#[derive(Clone, Copy)]
pub struct OwnedHeaderView<'a> {
    pub(super) inner: HeaderView<'a>,
    pub(super) request: Option<(&'a HeaderMap, Version)>,
}

impl fmt::Debug for OwnedHeaderView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedHeaderView").finish_non_exhaustive()
    }
}

/// A header set whose raw map and Content-Length values never escape in-domain.
///
/// Clone is available for intentional message forks and frozen snapshots, not
/// required to move a message between stages. Equality compares every literal
/// field occurrence (including Content-Length), its bytes and sensitivity, in
/// per-name order. Ordering of distinct names is not significant, matching
/// `http::HeaderMap` semantics. No values are returned by comparison; Debug also
/// hides values, including framing declarations.
///
/// These examples compile as external consumers of qpx-core. A consumer cannot
/// reach the raw storage or forge an ordinary name:
/// ```compile_fail,E0616
/// use qpx_core::http_message::Headers;
/// let headers = Headers::new();
/// let _ = headers.inner;
/// ```
/// ```compile_fail,E0423
/// use http::header::CONTENT_LENGTH;
/// use qpx_core::http_message::OrdinaryHeaderName;
/// let name = OrdinaryHeaderName(CONTENT_LENGTH);
/// ```
/// Nor can a raw name select a Content-Length `HeaderValue`:
/// ```compile_fail,E0308
/// use http::header::CONTENT_LENGTH;
/// use qpx_core::http_message::Headers;
/// let headers = Headers::new();
/// let _ = headers.get(&CONTENT_LENGTH);
/// ```
/// There is no raw-map trait escape:
/// ```compile_fail,E0277
/// use qpx_core::http_message::Headers;
/// fn raw<T: AsRef<http::HeaderMap>>(_: &T) {}
/// raw(&Headers::new());
/// ```
/// ```compile_fail,E0277
/// use qpx_core::http_message::Headers;
/// fn raw<T: std::ops::Deref<Target = http::HeaderMap>>(_: &T) {}
/// raw(&Headers::new());
/// ```
/// Standalone map export is private; only a full message's codec handoff can
/// release its framing values:
/// ```compile_fail,E0624
/// use qpx_core::http_message::Headers;
/// let _ = Headers::new().into_codec_headers();
/// ```
/// Policy regex mutation is deliberately not an external value-access API:
/// ```compile_fail,E0624
/// use qpx_core::http_message::Headers;
/// let mut headers = Headers::new();
/// headers.replace_header_regex(&http::header::CONTENT_LENGTH,
///     &regex::Regex::new(".*").unwrap(), "0");
/// ```
#[derive(Clone, Default)]
pub struct Headers {
    pub(super) inner: HeaderMap,
}

impl fmt::Debug for Headers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Headers").finish_non_exhaustive()
    }
}

impl PartialEq for Headers {
    fn eq(&self, other: &Self) -> bool {
        self.inner.len() == other.inner.len()
            && self.inner.keys().all(|name| {
                let left = self.inner.get_all(name);
                let right = other.inner.get_all(name);
                left.iter().count() == right.iter().count()
                    && left
                        .iter()
                        .zip(right.iter())
                        .all(|(a, b)| a == b && a.is_sensitive() == b.is_sensitive())
            })
    }
}

impl Eq for Headers {}

impl Headers {
    /// Literal presence, even when the declaration is malformed or conflicting.
    /// This does not parse or return the stored declaration.
    pub fn contains_content_length(&self) -> bool {
        self.inner.contains_key(CONTENT_LENGTH)
    }

    /// Literal presence of an ordinary field, including nontextual values.
    pub fn contains_key(&self, name: &OrdinaryHeaderName) -> bool {
        self.inner.contains_key(&name.0)
    }

    pub(crate) fn reserve(&mut self, additional: usize) {
        self.inner.reserve(additional);
    }

    // Only the compiled policy engine may request a textual replacement. No
    // callback, selected text or previous value leaves the owner.
    pub(crate) fn replace_header_regex(
        &mut self,
        name: &HeaderName,
        pattern: &regex::Regex,
        replacement: &str,
    ) -> bool {
        replace_header_regex(&mut self.inner, name, pattern, replacement)
    }

    /// An empty header set, with an absent Content-Length declaration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolve the declaration without losing absent, zero or error distinctions.
    pub fn declared_content_length(&self) -> Result<Option<u64>, ContentLengthError> {
        crate::http_content_length::declared_content_length(&self.inner)
    }

    /// Replace all occurrences with one canonical decimal declaration.
    pub fn set_content_length(&mut self, length: u64) {
        self.inner
            .insert(CONTENT_LENGTH, canonical_content_length_value(length));
    }

    /// Remove the declaration (different from declaring zero).
    pub fn remove_content_length(&mut self) {
        self.inner.remove(CONTENT_LENGTH);
    }

    /// Replace all occurrences with the given literal field value.
    ///
    /// This preserves the supplied bytes (padding, zero, empty, or a value the
    /// owner later refuses) without canonicalizing or validating them; the
    /// existing declaration validation still applies at [`Self::declared_content_length`]
    /// and at codec export. There is no return value, so the stored text is not
    /// exposed back to the caller. Prefer [`Self::set_content_length`] when the
    /// length is already resolved numerically.
    pub fn set_content_length_value(&mut self, value: HeaderValue) {
        self.inner.insert(CONTENT_LENGTH, value);
    }

    /// Append one literal field occurrence without changing existing values.
    ///
    /// This preserves padding and duplicates (including equal padded values that
    /// parse to the same length) until codec export canonicalizes them; a
    /// conflicting or invalid sequence still resolves through the existing
    /// [`Self::declared_content_length`] error and fails export. There is no
    /// return value, so stored text is never exposed.
    pub fn append_content_length_value(&mut self, value: HeaderValue) {
        self.inner.append(CONTENT_LENGTH, value);
    }

    /// Closed policy matching, diagnostic and Vary operations owned by qpx-core.
    ///
    /// The returned view preserves predicate matching for every field, including
    /// Content-Length, and preserves ordinary-field diagnostics. Content-Length
    /// trace diagnostics are redacted: `actual` is always `None` while `matched`
    /// still reports the predicate result. `joined_text` stays unrepresentable
    /// for Content-Length and `vary_selector` remains the literal opaque
    /// encoding.
    pub fn view(&self) -> OwnedHeaderView<'_> {
        OwnedHeaderView {
            inner: HeaderView::new(&self.inner),
            request: None,
        }
    }

    /// Request policy view matching the legacy H2/H3 decoder's Cookie joining.
    ///
    /// Only Cookie predicate matching and diagnostics change. The stored fields,
    /// other names, text selection and Vary selection remain untouched. Use
    /// [`Self::view`] for responses, trailers and protocol-neutral operations.
    pub fn request_policy_view(&self, version: Version) -> OwnedHeaderView<'_> {
        OwnedHeaderView {
            inner: HeaderView::new(&self.inner),
            request: Some((&self.inner, version)),
        }
    }

    /// The first occurrence of an ordinary field.
    pub fn get(&self, name: &OrdinaryHeaderName) -> Option<&HeaderValue> {
        self.inner.get(&name.0)
    }

    /// All ordinary field occurrences, in their original per-name order.
    pub fn get_all<'a>(
        &'a self,
        name: &OrdinaryHeaderName,
    ) -> impl Iterator<Item = &'a HeaderValue> + 'a {
        self.inner.get_all(&name.0).iter()
    }

    /// Replace an ordinary field, returning its previous first value, if any.
    pub fn insert(&mut self, name: OrdinaryHeaderName, value: HeaderValue) -> Option<HeaderValue> {
        self.inner.insert(name.0, value)
    }

    /// Append an ordinary field occurrence without changing existing values.
    pub fn append(&mut self, name: OrdinaryHeaderName, value: HeaderValue) {
        self.inner.append(name.0, value);
    }

    /// Remove every occurrence of an ordinary field.
    pub fn remove(&mut self, name: &OrdinaryHeaderName) -> Option<HeaderValue> {
        self.inner.remove(&name.0)
    }

    /// Render selected textual field occurrences for an external metadata message.
    /// Unlike ordinary-field access, this serializer preserves framing spellings
    /// and duplicates; it does not validate or canonicalize the live message.
    pub fn selected_fields_for_serialization(
        &self,
        selected: &[HeaderName],
    ) -> std::collections::HashMap<String, Vec<String>> {
        selected
            .iter()
            .filter_map(|name| {
                let values: Vec<_> = self
                    .inner
                    .get_all(name)
                    .iter()
                    .filter_map(|value| value.to_str().ok())
                    .map(str::to_owned)
                    .collect();
                (!values.is_empty()).then(|| (name.as_str().to_owned(), values))
            })
            .collect()
    }

    /// Render all textual field occurrences for an external metadata message.
    ///
    /// Unlike ordinary-field access, this serializer includes the framing
    /// declaration: a present Content-Length is validated and replaced by one
    /// canonical decimal occurrence, with the same rules and position as codec
    /// export. An absent declaration yields no occurrence, so absence stays
    /// distinct from zero. Other fields keep their spelling, per-name duplicate
    /// order and position; non-textual values are omitted. The live message and
    /// its raw map are never exposed, and the live declaration is unchanged.
    pub fn canonical_fields_for_serialization(
        &self,
    ) -> Result<Vec<(String, String)>, ContentLengthError> {
        let length = self.declared_content_length()?;
        let canonical = length.map(canonical_content_length_value);
        let mut fields = Vec::with_capacity(self.inner.len());
        let mut emitted_length = false;
        for (name, value) in self.inner.iter() {
            if name == CONTENT_LENGTH {
                if !emitted_length {
                    if let Some(canonical) = canonical.as_ref() {
                        fields.push((
                            name.as_str().to_owned(),
                            String::from_utf8_lossy(canonical.as_ref()).into_owned(),
                        ));
                    }
                    emitted_length = true;
                }
                continue;
            }
            if let Ok(text) = value.to_str() {
                fields.push((name.as_str().to_owned(), text.to_owned()));
            }
        }
        Ok(fields)
    }

    /// Closed cache persistence fields without a hot-path JSON round trip.
    ///
    /// Collects the historical textual field pairs directly (names and values
    /// as text, per-name duplicate order, literal Content-Length spellings,
    /// non-text omitted) while filtering the caller-supplied excluded names
    /// (cache `no-cache`/`private` fields). No pairs, maps or message parts
    /// escape; no caller-supplied serializer or field/value callback receives
    /// the framing declarations. The live head is not changed. The returned
    /// carrier offers only fixed JSON persistence operations with the historical
    /// array schema, so persisted metadata bytes are unchanged.
    ///
    /// The former arbitrary pair projection is deliberately unavailable:
    /// ```compile_fail,E0599
    /// use qpx_core::http_message::Headers;
    /// let _: Vec<(String, String)> = Headers::new().textual_fields_for_serialization();
    /// ```
    /// Persistence exports an opaque carrier, never an iterable pair carrier
    /// or raw JSON bytes:
    /// ```compile_fail,E0308
    /// use qpx_core::http_message::Headers;
    /// let _: Vec<(String, String)> = Headers::new().cache_fields(&Default::default());
    /// ```
    /// ```compile_fail,E0308
    /// use qpx_core::http_message::Headers;
    /// let _: Vec<u8> = Headers::new().cache_fields(&Default::default());
    /// ```
    pub fn cache_fields(&self, excluded: &std::collections::HashSet<String>) -> CacheFields {
        self.cache_fields_preserving(excluded, |_| false)
    }

    /// Capture selected fields even when their values are not ASCII text.
    pub fn cache_fields_preserving(
        &self,
        excluded: &std::collections::HashSet<String>,
        preserve_opaque: impl Fn(&str) -> bool,
    ) -> CacheFields {
        let mut inner = Vec::with_capacity(self.inner.len());
        for (name, value) in self.inner.iter() {
            if excluded.contains(name.as_str()) {
                continue;
            }
            if let Some(value) = CacheFieldValue::capture(value, preserve_opaque(name.as_str())) {
                inner.push((name.as_str().to_owned(), value));
            }
        }
        CacheFields { inner }
    }

    /// Serialize HTTP field lines without exporting a map or framing values.
    /// Used by the TRACE message/http serializer; preserves exact field bytes.
    pub fn write_http_field_lines(
        &self,
        output: &mut Vec<u8>,
        include: impl Fn(&HeaderName) -> bool,
    ) {
        for (name, value) in &self.inner {
            if include(name) {
                output.extend_from_slice(name.as_str().as_bytes());
                output.extend_from_slice(b": ");
                output.extend_from_slice(value.as_bytes());
                output.extend_from_slice(b"\r\n");
            }
        }
    }

    /// Render selected HTTP field lines for textual diagnostics, including framing
    /// spellings and duplicates. Non-text values render as empty text, not raw bytes.
    /// This does not validate or canonicalize the live message.
    pub fn write_textual_http_field_lines(
        &self,
        output: &mut String,
        include: impl Fn(&HeaderName) -> bool,
    ) {
        for (name, value) in &self.inner {
            if include(name) {
                output.push_str(name.as_str());
                output.push_str(": ");
                output.push_str(value.to_str().unwrap_or(""));
                output.push_str("\r\n");
            }
        }
    }

    /// Number of field occurrences, including framing fields and duplicates.
    /// This exposes only the count, never Content-Length values.
    pub fn field_count(&self) -> usize {
        self.inner.len()
    }

    /// Sum field-name and value byte lengths, including every framing occurrence.
    /// When `trim_ows` is set, exclude leading and trailing HTTP whitespace from
    /// each value. Only the aggregate is exposed, not framing field bytes.
    pub fn field_bytes(&self, trim_ows: bool) -> usize {
        self.inner.iter().fold(0usize, |total, (name, value)| {
            let bytes = value.as_bytes();
            let length = if trim_ows {
                let start = bytes
                    .iter()
                    .position(|b| !matches!(b, b' ' | b'\t'))
                    .unwrap_or(bytes.len());
                let end = bytes
                    .iter()
                    .rposition(|b| !matches!(b, b' ' | b'\t'))
                    .map_or(start, |i| i + 1);
                end - start
            } else {
                bytes.len()
            };
            total.saturating_add(name.as_str().len() + length)
        })
    }

    /// Iterate ordinary fields only. Content-Length is never included.
    pub fn iter(&self) -> impl Iterator<Item = (&HeaderName, &HeaderValue)> {
        self.inner
            .iter()
            .filter(|(name, _)| *name != CONTENT_LENGTH)
    }

    pub(super) fn into_codec_headers(mut self) -> Result<HeaderMap, ContentLengthError> {
        if let Some(length) = self.declared_content_length()? {
            self.set_content_length(length);
        }
        Ok(self.inner)
    }
}
