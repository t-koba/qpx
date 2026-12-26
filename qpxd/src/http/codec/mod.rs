pub(crate) mod conn_age;
pub mod h1;
pub mod h1_common;
pub mod h1_request_body;
pub mod h2;
pub mod interim;
pub(crate) mod lazy_timeout;

pub(crate) fn is_expected_peer_disconnect(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(is_expected_disconnect_io)
            || cause.downcast_ref::<::h2::Error>().is_some_and(|error| {
                error.get_io().is_some_and(is_expected_disconnect_io)
                    || (error.is_reset() && error.reason() == Some(::h2::Reason::CANCEL))
                    || (error.is_go_away() && error.reason() == Some(::h2::Reason::NO_ERROR))
            })
    })
}

fn is_expected_disconnect_io(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    )
}

/// RFC 9113 §8.2.3 and RFC 9114 §4.2.1: delimit field lines, even empty ones.
pub(crate) fn join_cookie_fields(headers: &mut http::HeaderMap) -> anyhow::Result<()> {
    use http::header::COOKIE;
    let mut values = headers.get_all(COOKIE).iter();
    let (Some(first), Some(second)) = (values.next(), values.next()) else {
        return Ok(());
    };
    let mut bytes = first.as_bytes().to_vec();
    let mut sensitive = first.is_sensitive();
    for value in std::iter::once(second).chain(values) {
        bytes.extend_from_slice(b"; ");
        bytes.extend_from_slice(value.as_bytes());
        sensitive |= value.is_sensitive();
    }
    let mut merged = http::HeaderValue::from_maybe_shared(bytes::Bytes::from(bytes))?;
    merged.set_sensitive(sensitive);
    headers.insert(COOKIE, merged);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_expected_peer_disconnect;
    use anyhow::Context as _;

    #[test]
    fn classifies_wrapped_peer_disconnects() {
        let error = Err::<(), _>(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "peer closed",
        ))
        .context("response write failed")
        .expect_err("wrapped error");

        assert!(is_expected_peer_disconnect(&error));
    }

    #[test]
    fn does_not_hide_unrelated_io_failures() {
        let error = anyhow::Error::from(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        ));

        assert!(!is_expected_peer_disconnect(&error));
    }
}
