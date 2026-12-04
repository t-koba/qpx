use qpx_core::http_message::{OrdinaryHeaderMut, OrdinaryHeaderName};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StreamPriority {
    pub(crate) urgency: u8,
    pub(crate) incremental: bool,
}

impl Default for StreamPriority {
    fn default() -> Self {
        Self {
            urgency: 3,
            incremental: false,
        }
    }
}

pub(crate) fn priority_from_header_fields(
    headers: &impl OrdinaryHeaderMut,
) -> Option<StreamPriority> {
    let name = OrdinaryHeaderName::try_from("priority").expect("priority is an ordinary field");
    let mut values = headers.ordinary_values(&name);
    let first = values.next()?;
    if first.to_str().is_err() || values.any(|value| value.to_str().is_err()) {
        return None;
    }
    let priority =
        match qpx_http::structured_fields::parse_ordinary_dictionary_fields(headers, &name) {
            Ok(Some(dictionary)) => parse_priority_dictionary(&dictionary),
            Ok(None) | Err(_) => StreamPriority::default(),
        };
    Some(priority)
}

fn parse_priority_dictionary(
    dictionary: &qpx_http::structured_fields::Dictionary,
) -> StreamPriority {
    let mut priority = StreamPriority::default();
    if let Some(qpx_http::structured_fields::ListEntry::Item(item)) = dictionary.get("u")
        && let qpx_http::structured_fields::BareItem::Integer(value) = item.bare_item
        && let Ok(urgency) = u8::try_from(value)
        && urgency <= 7
    {
        priority.urgency = urgency;
    }
    if let Some(qpx_http::structured_fields::ListEntry::Item(item)) = dictionary.get("i")
        && let qpx_http::structured_fields::BareItem::Boolean(incremental) = item.bare_item
    {
        priority.incremental = incremental;
    }
    priority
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

    #[test]
    fn interprets_rfc9218_priority_dictionary() {
        let dictionary = qpx_http::structured_fields::parse_dictionary(b"u=0, i=?1")
            .expect("valid priority dictionary");
        assert_eq!(
            parse_priority_dictionary(&dictionary),
            StreamPriority {
                urgency: 0,
                incremental: true
            }
        );

        let dictionary = qpx_http::structured_fields::parse_dictionary(b"u=9")
            .expect("valid dictionary with out-of-range urgency");
        assert_eq!(parse_priority_dictionary(&dictionary).urgency, 3);
    }
}
