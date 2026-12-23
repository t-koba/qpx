//! URI character classes shared by the protocol codecs.
//!
//! One owner for the RFC 3986 grammar keeps the HTTP/3 field validation and
//! the cache's No-Vary-Search path check from drifting apart.

/// RFC 3986 `pchar` = `unreserved / pct-encoded / sub-delims / ":" / "@"`.
///
/// A single byte cannot decide `pct-encoded`, so `%` is not included here:
/// callers that validate percent escapes handle `%` together with its two
/// hex digits themselves.
pub fn is_pchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

#[cfg(test)]
mod tests {
    use super::is_pchar;

    #[test]
    fn pchar_is_unreserved_sub_delims_colon_and_at() {
        for byte in b"abcXYZ019-._~!$&'()*+,;=:@".iter().copied() {
            assert!(is_pchar(byte), "{byte:#04x} is a pchar");
        }
        for byte in b"%/?#[] \x00\"<>\\^`{|}".iter().copied() {
            assert!(!is_pchar(byte), "{byte:#04x} is not a pchar");
        }
    }
}
