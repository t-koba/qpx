//! RFC 9218 priority fields for HTTP/3 request streams.

use crate::structured_fields::{BareItem, Dictionary, ListEntry};

/// HTTP/3 priority state for a request stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamPriority {
    /// Priority urgency, where lower values are more urgent.
    pub urgency: u8,
    /// Whether the stream should be scheduled incrementally.
    pub incremental: bool,
}

impl Default for StreamPriority {
    fn default() -> Self {
        Self {
            urgency: 3,
            incremental: false,
        }
    }
}

/// Interprets a Priority field dictionary: `u` urgency (0-7) and `i` incremental.
pub fn from_dictionary(dictionary: &Dictionary) -> StreamPriority {
    let mut priority = StreamPriority::default();
    if let Some(ListEntry::Item(item)) = dictionary.get("u")
        && let BareItem::Integer(value) = item.bare_item
        && let Ok(urgency) = u8::try_from(value)
        && urgency <= 7
    {
        priority.urgency = urgency;
    }
    if let Some(ListEntry::Item(item)) = dictionary.get("i")
        && let BareItem::Boolean(incremental) = item.bare_item
    {
        priority.incremental = incremental;
    }
    priority
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structured_fields::parse_dictionary;

    #[test]
    fn interprets_rfc9218_priority_dictionary() {
        let dictionary = parse_dictionary(b"u=0, i=?1").expect("valid priority dictionary");
        assert_eq!(
            from_dictionary(&dictionary),
            StreamPriority {
                urgency: 0,
                incremental: true
            }
        );

        let dictionary =
            parse_dictionary(b"u=9").expect("valid dictionary with out-of-range urgency");
        assert_eq!(from_dictionary(&dictionary).urgency, 3);
    }
}
