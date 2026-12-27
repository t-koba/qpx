//! RFC 9209 `Proxy-Status` field handling.

use crate::structured_fields::{
    BareItem, Item, Key, ListEntry, ListSerializer, SfvString, Token, parse_ordinary_list_fields,
};
use http::{HeaderName, HeaderValue};
use qpx_core::http_message::{OrdinaryHeaderMut, OrdinaryHeaderName};
use std::cell::RefCell;
use thiserror::Error;

static PROXY_STATUS: HeaderName = HeaderName::from_static("proxy-status");

#[derive(Debug, Clone, PartialEq, Eq, Error)]
/// Reasons `Proxy-Status` field handling fails.
pub enum ProxyStatusError {
    #[error("Proxy-Status is not a valid RFC 9651 List: {0}")]
    /// An existing field is not a valid RFC 9651 List.
    StructuredField(String),
    #[error("Proxy-Status member must identify a proxy with a String or Token")]
    /// A list member or parameter target is not a valid proxy identifier.
    InvalidMember,
    #[error("proxy identifier is not a valid RFC 9651 String")]
    /// Proxy identifier cannot be encoded as a Token or String.
    InvalidProxyIdentifier,
    #[error("Proxy-Status error type is not a valid RFC 9651 Token")]
    /// The error type is not a valid RFC 9651 Token.
    InvalidErrorType,
    #[error("Proxy-Status cannot be represented as an HTTP field value")]
    /// Field cannot be represented as an HTTP field value.
    InvalidHeaderValue,
}

/// Appends `proxy_identifier` as the last member of the `Proxy-Status` list.
///
/// Existing members are validated and preserved; a present field is
/// re-serialized. Rejects invalid existing members or identifiers.
pub fn append_proxy_status(
    headers: &mut impl OrdinaryHeaderMut,
    proxy_identifier: &str,
) -> Result<(), ProxyStatusError> {
    let name = OrdinaryHeaderName::try_from(PROXY_STATUS.clone()).expect("ordinary");
    if headers.ordinary_values(&name).next().is_none() && is_sfv_token(proxy_identifier.as_bytes())
    {
        let value = proxy_identifier_value(proxy_identifier)?;
        headers.ordinary_insert(name, value);
        return Ok(());
    }
    let mut list = parse_ordinary_list_fields(headers, &name)
        .map_err(|error| ProxyStatusError::StructuredField(error.to_string()))?
        .unwrap_or_default();
    for entry in &list {
        let ListEntry::Item(item) = entry else {
            return Err(ProxyStatusError::InvalidMember);
        };
        if !matches!(item.bare_item, BareItem::String(_) | BareItem::Token(_)) {
            return Err(ProxyStatusError::InvalidMember);
        }
    }
    let bare_item = proxy_identifier_bare_item(proxy_identifier)?;
    list.push(ListEntry::Item(Item::new(bare_item)));
    let mut serializer = ListSerializer::new();
    serializer.members(&list);
    let value = serializer
        .finish()
        .ok_or(ProxyStatusError::InvalidHeaderValue)?;
    headers.ordinary_remove(&name);
    headers.ordinary_insert(
        name,
        HeaderValue::from_str(&value).map_err(|_| ProxyStatusError::InvalidHeaderValue)?,
    );
    Ok(())
}

/// Attaches an RFC 9209 `error` parameter to the last proxy member of an
/// existing Proxy-Status list, appending `proxy_identifier` first if no field
/// is present. Existing members and parameters are preserved.
pub fn append_proxy_status_error(
    headers: &mut impl OrdinaryHeaderMut,
    proxy_identifier: &str,
    error: &str,
) -> Result<(), ProxyStatusError> {
    let Ok(name) = OrdinaryHeaderName::try_from(PROXY_STATUS.clone()) else {
        return Err(ProxyStatusError::InvalidMember);
    };
    if headers.ordinary_values(&name).next().is_none() {
        append_proxy_status(headers, proxy_identifier)?;
    }
    let mut list = parse_ordinary_list_fields(headers, &name)
        .map_err(|error| ProxyStatusError::StructuredField(error.to_string()))?
        .ok_or(ProxyStatusError::InvalidMember)?;
    let Some(ListEntry::Item(item)) = list.last_mut() else {
        return Err(ProxyStatusError::InvalidMember);
    };
    let Ok(key) = Key::try_from("error".to_string()) else {
        return Err(ProxyStatusError::InvalidMember);
    };
    let error =
        Token::try_from(error.to_string()).map_err(|_| ProxyStatusError::InvalidErrorType)?;
    item.params.insert(key, BareItem::Token(error));
    let mut serializer = ListSerializer::new();
    serializer.members(&list);
    let value = serializer
        .finish()
        .ok_or(ProxyStatusError::InvalidHeaderValue)?;
    headers.ordinary_remove(&name);
    headers.ordinary_insert(
        name,
        HeaderValue::from_str(&value).map_err(|_| ProxyStatusError::InvalidHeaderValue)?,
    );
    Ok(())
}

fn proxy_identifier_bare_item(identifier: &str) -> Result<BareItem, ProxyStatusError> {
    match Token::try_from(identifier.to_string()) {
        Ok(token) => Ok(BareItem::Token(token)),
        Err(_) => SfvString::try_from(identifier.to_string())
            .map(BareItem::String)
            .map_err(|_| ProxyStatusError::InvalidProxyIdentifier),
    }
}

const MAX_CACHED_PROXY_IDENTIFIERS: usize = 16;

struct CachedProxyIdentifier {
    identifier: String,
    value: HeaderValue,
}

thread_local! {
    static CACHED_PROXY_IDENTIFIERS: RefCell<Vec<CachedProxyIdentifier>> = const {
        RefCell::new(Vec::new())
    };
}

/// Returns the cached Structured Fields encoding of a proxy identifier, as a
/// Token when it is a valid token or otherwise as a String.
pub fn proxy_identifier_value(identifier: &str) -> Result<HeaderValue, ProxyStatusError> {
    CACHED_PROXY_IDENTIFIERS.with_borrow_mut(|cached| {
        if let Some(index) = cached
            .iter()
            .position(|entry| entry.identifier == identifier)
        {
            let value = cached[index].value.clone();
            let last = cached.len() - 1;
            if index != last {
                cached.swap(index, last);
            }
            return Ok(value);
        }
        let serialized = if is_sfv_token(identifier.as_bytes()) {
            identifier.to_string()
        } else {
            let bare_item = proxy_identifier_bare_item(identifier)?;
            let list = [ListEntry::Item(Item::new(bare_item))];
            let mut serializer = ListSerializer::new();
            serializer.members(&list);
            serializer
                .finish()
                .ok_or(ProxyStatusError::InvalidHeaderValue)?
        };
        let value =
            HeaderValue::from_str(&serialized).map_err(|_| ProxyStatusError::InvalidHeaderValue)?;
        if cached.len() == MAX_CACHED_PROXY_IDENTIFIERS {
            cached.remove(0);
        }
        cached.push(CachedProxyIdentifier {
            identifier: identifier.to_string(),
            value: value.clone(),
        });
        Ok(value)
    })
}

fn is_sfv_token(value: &[u8]) -> bool {
    let Some((&first, rest)) = value.split_first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'*')
        && rest.iter().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                        | b':'
                        | b'/'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;

    #[test]
    fn appends_current_proxy_after_existing_chain() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "proxy-status",
            HeaderValue::from_static("origin-gateway;received-status=200"),
        );
        append_proxy_status(&mut headers, "edge.example").expect("append");
        assert_eq!(
            headers.get("proxy-status").expect("field"),
            "origin-gateway;received-status=200, edge.example"
        );
    }

    #[test]
    fn proxy_identifier_value_quotes_non_token_identifier() {
        let value = proxy_identifier_value("qpx edge").expect("valid proxy identifier");
        assert_eq!(value.as_bytes(), b"\"qpx edge\"");
    }

    #[test]
    fn serializes_non_token_identifier_as_string() {
        let mut headers = HeaderMap::new();
        append_proxy_status(&mut headers, "qpx edge").expect("append");
        assert_eq!(headers.get("proxy-status").expect("field"), "\"qpx edge\"");
    }

    #[test]
    fn appends_error_parameter_to_current_proxy_member() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "proxy-status",
            HeaderValue::from_static("upstream;received-status=200, qpx"),
        );
        append_proxy_status_error(&mut headers, "qpx", "incremental_refused").expect("error param");
        assert_eq!(
            headers.get("proxy-status").expect("field"),
            "upstream;received-status=200, qpx;error=incremental_refused"
        );
    }

    #[test]
    fn rejects_non_token_error_type() {
        let mut headers = HeaderMap::new();
        let result = append_proxy_status_error(&mut headers, "qpx", "not a token");
        assert!(matches!(result, Err(ProxyStatusError::InvalidErrorType)));
    }

    #[test]
    fn appends_error_parameter_when_field_is_absent() {
        let mut headers = HeaderMap::new();
        append_proxy_status_error(&mut headers, "qpx", "incremental_refused").expect("error param");
        assert_eq!(
            headers.get("proxy-status").expect("field"),
            "qpx;error=incremental_refused"
        );
    }

    #[test]
    fn serializes_extended_token_identifier_without_quoting() {
        let mut headers = HeaderMap::new();
        append_proxy_status(&mut headers, "edge_1:8443/path").expect("append");
        assert_eq!(
            headers.get("proxy-status").expect("field"),
            "edge_1:8443/path"
        );
    }
}
