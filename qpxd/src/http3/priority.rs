use qpx_core::http_message::{OrdinaryHeaderMut, OrdinaryHeaderName};

pub(crate) use qpx_http::priority::StreamPriority;

pub(crate) fn priority_from_header_fields(
    headers: &impl OrdinaryHeaderMut,
) -> Option<StreamPriority> {
    let name = OrdinaryHeaderName::try_from("priority").ok()?;
    let mut values = headers.ordinary_values(&name);
    let first = values.next()?;
    if first.to_str().is_err() || values.any(|value| value.to_str().is_err()) {
        return None;
    }
    let priority =
        match qpx_http::structured_fields::parse_ordinary_dictionary_fields(headers, &name) {
            Ok(Some(dictionary)) => qpx_http::priority::from_dictionary(&dictionary),
            Ok(None) | Err(_) => StreamPriority::default(),
        };
    Some(priority)
}

#[cfg(test)]
mod tests {
    use crate::http3::priority::*;

    #[test]
    fn combines_repeated_ordinary_priority_fields() {
        use qpx_core::http_message::{Headers, OrdinaryHeaderMut, OrdinaryHeaderName};

        let mut headers = Headers::new();
        assert_eq!(priority_from_header_fields(&headers), None);
        let name = OrdinaryHeaderName::try_from("priority").expect("ordinary priority name");
        headers.ordinary_append(name.clone(), http::HeaderValue::from_static("u=1"));
        headers.ordinary_append(name, http::HeaderValue::from_static("i"));

        assert_eq!(
            priority_from_header_fields(&headers),
            Some(StreamPriority {
                urgency: 1,
                incremental: true,
            })
        );
    }
}
