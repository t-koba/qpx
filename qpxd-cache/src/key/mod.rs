use super::types::CacheRequestKey;
use anyhow::Result;
use hyper::Method;
use qpx_core::http_message::{OrdinaryHeaderName, Request as OwnerRequest};
use qpx_http::protocol::address::format_authority_host_port;
use std::cell::RefCell;
use std::sync::Arc;
use url::Url;

fn host_name() -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from("host").expect("host is ordinary")
}

struct CachedRequestKey {
    method: Method,
    uri: http::Uri,
    host: Option<http::HeaderValue>,
    default_scheme: String,
    key: Option<CacheRequestKey>,
    primary_hash: Option<Arc<str>>,
}

thread_local! {
    static CACHED_REQUEST_KEY: RefCell<Option<CachedRequestKey>> = const { RefCell::new(None) };
}

impl CacheRequestKey {
    /// Builds the cache key for looking up a request, returning `None` when the
    /// request has no usable authority.
    ///
    /// The scheme defaults to `default_scheme` for origin-form targets, the
    /// authority comes from the absolute target or the first `Host` header and
    /// is normalized, and the method is reduced to its cache method group.
    /// Identical consecutive request heads reuse the normalized components.
    pub fn for_lookup<B>(req: &OwnerRequest<B>, default_scheme: &str) -> Result<Option<Self>> {
        Self::for_target(req, default_scheme)
    }

    /// Builds the target cache key used by storage and invalidation, with the
    /// same normalization and `None` behavior as `for_lookup`.
    ///
    /// Callers that already hold only the method, target URI, and first `Host`
    /// value can pass a reduced request head instead of a full request.
    pub fn for_target<B>(req: &OwnerRequest<B>, default_scheme: &str) -> Result<Option<Self>> {
        let host_name = host_name();
        let host = req.headers().get(&host_name);
        if let Some(key) = CACHED_REQUEST_KEY.with_borrow(|cached| {
            cached
                .as_ref()
                .filter(|cached| {
                    cached.method == *req.method()
                        && cached.uri == *req.uri()
                        && cached.host.as_ref() == host
                        && cached.default_scheme == default_scheme
                })
                .map(|cached| cached.key.clone())
        }) {
            return Ok(key);
        }
        let key = Self::for_target_uncached(req, default_scheme)?;
        let primary_hash = key
            .as_ref()
            .map(|key| Arc::from(key.compute_primary_hash()));
        CACHED_REQUEST_KEY.with_borrow_mut(|cached| {
            *cached = Some(CachedRequestKey {
                method: req.method().clone(),
                uri: req.uri().clone(),
                host: host.cloned(),
                default_scheme: default_scheme.to_string(),
                key: key.clone(),
                primary_hash,
            });
        });
        Ok(key)
    }

    fn for_target_uncached<B>(req: &OwnerRequest<B>, default_scheme: &str) -> Result<Option<Self>> {
        let scheme = req
            .uri()
            .scheme_str()
            .unwrap_or(default_scheme)
            .trim()
            .to_ascii_lowercase();
        let authority = req
            .uri()
            .authority()
            .and_then(|a| normalize_authority(a.as_str(), scheme.as_str()))
            .or_else(|| {
                req.headers()
                    .get(&host_name())
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| normalize_authority(v, scheme.as_str()))
            });

        let Some(authority) = authority.filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());

        Ok(Some(Self::from_parts(
            Arc::from(cache_method_group(req.method())),
            Arc::from(scheme),
            Arc::from(authority),
            Arc::from(path_and_query),
        )))
    }

    /// Builds a lookup key from components that already satisfy the same
    /// normalization rules as `for_target_uncached`: a lowercased scheme, the
    /// output of `normalize_authority` for the authority, and the origin-form
    /// path-and-query. Callers that already hold pre-parsed request data use
    /// this to skip a redundant URI parse on hot paths.
    pub fn from_normalized_parts(
        method: &'static str,
        scheme: &'static str,
        authority: String,
        path_and_query: String,
    ) -> Self {
        Self::from_parts(
            std::sync::Arc::from(method),
            std::sync::Arc::from(scheme),
            std::sync::Arc::from(authority),
            std::sync::Arc::from(path_and_query),
        )
    }

    /// Hex SHA-256 of the primary key components (method group, scheme,
    /// authority, path, and query). Variants and content digests share this
    /// primary hash.
    pub fn primary_hash(&self) -> String {
        self.primary_hash_arc().to_string()
    }

    /// Rebuilds this key's absolute target URL, or `None` when the components
    /// do not form a valid URL.
    pub fn absolute_url(&self) -> Option<Url> {
        Url::parse(
            format!(
                "{}://{}{}",
                self.scheme, self.authority, self.path_and_query
            )
            .as_str(),
        )
        .ok()
    }

    /// Returns a copy of this key with a different method group, leaving the
    /// scheme, authority, path and query, and content digest unchanged.
    pub fn with_method_group(&self, method: impl Into<String>) -> Self {
        Self {
            method: Arc::from(method.into()),
            scheme: self.scheme.clone(),
            authority: self.authority.clone(),
            path_and_query: self.path_and_query.clone(),
            content_digest: self.content_digest.clone(),
            primary_index_storage_key: Arc::new(std::sync::OnceLock::new()),
        }
    }

    /// Returns a copy of this key bound to a request content digest, which
    /// distinguishes content-bound variants (such as QUERY) without changing the
    /// primary hash or index.
    pub fn with_content_digest(&self, digest: impl Into<String>) -> Self {
        let mut key = self.clone();
        key.content_digest = Some(std::sync::Arc::from(digest.into()));
        key
    }

    pub(crate) fn from_parts(
        method: Arc<str>,
        scheme: Arc<str>,
        authority: Arc<str>,
        path_and_query: Arc<str>,
    ) -> Self {
        Self {
            method,
            scheme,
            authority,
            path_and_query,
            content_digest: None,
            primary_index_storage_key: Arc::new(std::sync::OnceLock::new()),
        }
    }

    pub(crate) fn primary_hash_arc(&self) -> Arc<str> {
        if let Some(primary_hash) = CACHED_REQUEST_KEY.with_borrow(|cached| {
            cached.as_ref().and_then(|cached| {
                cached
                    .key
                    .as_ref()
                    .filter(|key| self.same_primary_key(key))
                    .and(cached.primary_hash.clone())
            })
        }) {
            return primary_hash;
        }
        Arc::from(self.compute_primary_hash())
    }

    pub(crate) fn primary_index_storage_key_arc(&self) -> Arc<str> {
        self.primary_index_storage_key
            .get_or_init(|| {
                Arc::from(super::vary::index_storage_key(
                    self.primary_hash_arc().as_ref(),
                ))
            })
            .clone()
    }

    /// Storage key of the primary variant index, computed once per key.
    pub fn primary_index_storage_key(&self) -> Arc<str> {
        self.primary_index_storage_key_arc()
    }

    fn compute_primary_hash(&self) -> String {
        super::hash::sha256_hex_parts(&[
            self.method.as_bytes(),
            b"|",
            self.scheme.as_bytes(),
            b"|",
            self.authority.as_bytes(),
            b"|",
            self.path_and_query.as_bytes(),
        ])
    }

    fn same_primary_key(&self, other: &Self) -> bool {
        self.method == other.method
            && self.scheme == other.scheme
            && self.authority == other.authority
            && self.path_and_query == other.path_and_query
    }
}

pub fn cache_method_group(method: &Method) -> String {
    if *method == Method::GET {
        "GET".to_string()
    } else if *method == Method::HEAD {
        "HEAD".to_string()
    } else {
        method.as_str().to_ascii_uppercase()
    }
}

/// Normalizes an authority string for cache keying: trims whitespace, lowercases
/// the host, removes the scheme's default port, and brackets IPv6 literals.
///
/// The scheme only selects the default port (`https` uses 443, anything else
/// uses 80). Returns `None` when the authority is empty or invalid.
pub fn normalize_authority(raw: &str, scheme: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let normalized_scheme = if scheme.eq_ignore_ascii_case("https") {
        "https"
    } else {
        "http"
    };
    // Fast path for plain registrable names without a port or IPv6 brackets.
    // The accepted character set is a strict subset of the URI authority
    // grammar, so anything this accepts is also what the full validation
    // below would return; everything else falls back to that path.
    if !raw.contains(':')
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
    {
        return Some(raw.to_ascii_lowercase());
    }
    let uri = http::Uri::builder()
        .scheme(normalized_scheme)
        .authority(raw)
        .path_and_query("/")
        .build()
        .ok()?;
    let authority = uri.authority()?;
    let host = normalize_host(authority.host());

    if let Some(port) = authority.port_u16() {
        let default_port = match normalized_scheme {
            "https" => 443,
            _ => 80,
        };
        if port == default_port {
            return Some(host);
        }
        return Some(format_authority_host_port(host.as_str(), port));
    }
    Some(host)
}

fn normalize_host(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    if host.starts_with('[') && host.ends_with(']') {
        host
    } else if host.contains(':') {
        format!("[{}]", host)
    } else {
        host
    }
}

pub fn normalize_url_authority(url: &Url) -> Option<String> {
    let host = normalize_host(url.host_str()?);
    let default_port = match url.scheme() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    match url.port() {
        Some(port) if port != default_port => Some(format_authority_host_port(host.as_str(), port)),
        _ => Some(host),
    }
}

#[cfg(test)]
mod tests;
