use qpx_core::http_message::{Headers, OrdinaryHeaderName};

/// RFC 10036 Sec 3: only a Boolean true Structured Field Item requests
/// incremental forwarding. Absent, false, non-Boolean, malformed or repeated
/// fields are ignored.
pub(crate) fn incremental_enabled(headers: &Headers) -> bool {
    let Ok(name) = OrdinaryHeaderName::try_from("incremental") else {
        return false;
    };
    let mut values = headers.get_all(&name);
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(item) = qpx_http::structured_fields::parse_item(value.as_bytes()) else {
        return false;
    };
    matches!(
        item.bare_item,
        qpx_http::structured_fields::BareItem::Boolean(true)
    )
}
