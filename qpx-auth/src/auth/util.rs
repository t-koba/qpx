pub(super) fn sha256_digest(input: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    Sha256::digest(input).into()
}

pub(super) fn escape_quoted_header_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => {
                out.push('\\');
                out.push('"');
            }
            '\\' => {
                out.push('\\');
                out.push('\\');
            }
            '\r' | '\n' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}
