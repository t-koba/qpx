//! LOCK/UNLOCK and If-header evaluation.

use super::*;

pub(super) fn parse_timeout(headers: &Headers, maximum: u64) -> u64 {
    headers
        .get(&OrdinaryHeaderName::try_from("timeout").expect("WebDAV field is ordinary"))
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .split(',')
                .find_map(|item| item.trim().strip_prefix("Second-")?.parse::<u64>().ok())
        })
        .unwrap_or(maximum)
        .min(maximum)
        .max(1)
}

pub(super) fn if_header_tokens(header: &str) -> impl Iterator<Item = &str> {
    header
        .split('<')
        .skip(1)
        .filter_map(|remainder| remainder.split_once('>').map(|(token, _)| token))
}

pub(super) fn lock_response(
    lock: &LockRecord,
    timeout_seconds: u64,
    status: StatusCode,
) -> Result<Response<Vec<u8>>> {
    let scope = match lock.scope {
        LockScope::Exclusive => "exclusive",
        LockScope::Shared => "shared",
    };
    let depth = match lock.depth {
        LockDepth::Zero => "0",
        LockDepth::Infinity => "infinity",
    };
    let body = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:{scope}/></D:lockscope><D:depth>{depth}</D:depth><D:locktoken><D:href>{}</D:href></D:locktoken><D:timeout>Second-{timeout_seconds}</D:timeout></D:activelock></D:lockdiscovery></D:prop>"#,
        escape_xml(&lock.token)
    );
    let mut response = response_with_header(
        status,
        body.into_bytes(),
        HeaderName::try_from("lock-token")?,
        HeaderValue::from_str(&format!("<{}>", lock.token))?,
    )?;
    append_header(
        &mut response,
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    )?;
    Ok(response)
}

pub(super) fn locked_status() -> StatusCode {
    StatusCode::from_u16(423).expect("423 is a valid HTTP status")
}

impl<S: WebDavStore> WebDavService<S> {
    pub(super) fn lock(
        &self,
        resource: &ResourceId,
        headers: &Headers,
        body: &[u8],
    ) -> Result<Response<Vec<u8>>> {
        reject_unsafe_xml(body)?;
        let timeout_seconds = parse_timeout(headers, self.max_lock_timeout_seconds);
        let depth = match headers
            .get(&OrdinaryHeaderName::try_from("depth").expect("WebDAV field is ordinary"))
            .and_then(|value| value.to_str().ok())
        {
            Some("0") => LockDepth::Zero,
            Some("infinity") | None => LockDepth::Infinity,
            _ => return response(StatusCode::BAD_REQUEST, Vec::new()),
        };
        if body.is_empty() {
            let supplied = headers
                .get(&OrdinaryHeaderName::try_from("if").expect("WebDAV field is ordinary"))
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            let Some(mut lock) = self
                .store
                .locks(resource, true)?
                .into_iter()
                .find(|lock| supplied.contains(&lock.token))
            else {
                return response(StatusCode::PRECONDITION_FAILED, Vec::new());
            };
            lock.expires_unix_seconds = SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_secs()
                .saturating_add(timeout_seconds);
            self.store.put_lock(&lock)?;
            return lock_response(&lock, timeout_seconds, StatusCode::OK);
        }
        let scope = if String::from_utf8_lossy(body).contains("shared") {
            LockScope::Shared
        } else {
            LockScope::Exclusive
        };
        let existing = self.store.locks(resource, true)?;
        if existing
            .iter()
            .any(|lock| lock.scope == LockScope::Exclusive || scope == LockScope::Exclusive)
        {
            return response(locked_status(), Vec::new());
        }
        let created = self.store.metadata(resource)?.is_none();
        if created {
            if !self.parent_collection_exists(resource)? {
                return response(StatusCode::CONFLICT, Vec::new());
            }
            self.store.put(resource, &[], None)?;
        }
        let token = format!("opaquelocktoken:{}", Uuid::new_v4());
        let expires_unix_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .saturating_add(timeout_seconds);
        let lock = LockRecord {
            token: token.clone(),
            resource: resource.clone(),
            owner_xml: (!body.is_empty()).then(|| String::from_utf8_lossy(body).into_owned()),
            depth,
            scope,
            expires_unix_seconds,
        };
        self.store.put_lock(&lock)?;
        lock_response(
            &lock,
            timeout_seconds,
            if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            },
        )
    }
    pub(super) fn unlock(
        &self,
        resource: &ResourceId,
        headers: &Headers,
    ) -> Result<Response<Vec<u8>>> {
        let Some(token) = headers
            .get(&OrdinaryHeaderName::try_from("lock-token").expect("WebDAV field is ordinary"))
            .and_then(|value| value.to_str().ok())
            .map(|value| value.trim().trim_start_matches('<').trim_end_matches('>'))
        else {
            return response(StatusCode::BAD_REQUEST, Vec::new());
        };
        let owns_token = self
            .store
            .locks(resource, false)?
            .iter()
            .any(|lock| lock.token == token);
        if !owns_token || !self.store.remove_lock(token)? {
            return response(StatusCode::CONFLICT, Vec::new());
        }
        response(StatusCode::NO_CONTENT, Vec::new())
    }
    pub(super) fn lock_failure_status(
        &self,
        resource: &ResourceId,
        headers: &Headers,
    ) -> Result<Option<StatusCode>> {
        let locks = self.store.locks(resource, true)?;
        let if_header = headers
            .get(&OrdinaryHeaderName::try_from("if").expect("WebDAV field is ordinary"))
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !if_header.is_empty() && !self.if_header_satisfied(resource, if_header, &locks)? {
            return Ok(Some(StatusCode::PRECONDITION_FAILED));
        }
        if locks.is_empty() {
            return Ok(None);
        }
        let if_match = headers
            .get(
                &OrdinaryHeaderName::try_from(http::header::IF_MATCH)
                    .expect("WebDAV field is ordinary"),
            )
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if locks.iter().all(|lock| {
            if_header_tokens(if_header).any(|token| token == lock.token)
                || if_match.contains(&lock.token)
        }) {
            Ok(None)
        } else if headers
            .contains_key(&OrdinaryHeaderName::try_from("if").expect("WebDAV field is ordinary"))
        {
            Ok(Some(StatusCode::PRECONDITION_FAILED))
        } else {
            Ok(Some(locked_status()))
        }
    }
    pub(super) fn if_header_satisfied(
        &self,
        resource: &ResourceId,
        header: &str,
        locks: &[LockRecord],
    ) -> Result<bool> {
        let etag = self.store.metadata(resource)?.map(|metadata| metadata.etag);
        let mut lists = Vec::new();
        let mut remaining = header;
        while let Some(start) = remaining.find('(') {
            remaining = &remaining[start + 1..];
            let Some(end) = remaining.find(')') else {
                break;
            };
            lists.push(&remaining[..end]);
            remaining = &remaining[end + 1..];
        }
        if lists.is_empty() {
            return Ok(false);
        }
        if let Some(etag) = etag.as_deref()
            && lists.iter().any(|list| {
                locks
                    .iter()
                    .any(|lock| list.contains(&format!("<{}>", lock.token)))
                    && list.contains(&format!("[{etag}]"))
            })
        {
            return Ok(true);
        }
        Ok(lists.into_iter().any(|list| {
            let mut cursor = list.trim();
            let mut satisfied = true;
            let mut conditions = 0usize;
            while !cursor.is_empty() {
                let (negate, rest) = if let Some(rest) = cursor.strip_prefix("Not ") {
                    (true, rest.trim_start())
                } else {
                    (false, cursor)
                };
                let (value, rest, is_token) = if let Some(rest) = rest.strip_prefix('<') {
                    let Some(end) = rest.find('>') else {
                        return false;
                    };
                    (&rest[..end], &rest[end + 1..], true)
                } else if let Some(rest) = rest.strip_prefix('[') {
                    let Some(end) = rest.find(']') else {
                        return false;
                    };
                    (&rest[..end], &rest[end + 1..], false)
                } else {
                    return false;
                };
                let mut condition = if is_token {
                    locks.iter().any(|lock| lock.token == value)
                } else {
                    etag.as_deref().is_some_and(|etag| {
                        etag == value || etag.trim_matches('"') == value.trim_matches('"')
                    })
                };
                if negate {
                    condition = !condition;
                }
                satisfied &= condition;
                conditions += 1;
                cursor = rest.trim_start();
            }
            conditions > 0 && satisfied
        }))
    }
}
