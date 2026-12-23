use super::*;

#[test]
fn raw_request_reads_the_declared_content_length_through_the_owner() {
    // A comma list of equal members is one length, so a request that
    // declares a body length is one that may carry a body.
    let declared_body = [httparse::Header {
        name: "Content-Length",
        value: b"16, 16",
    }];
    assert!(request_has_body_or_expect(&declared_body));

    // A declared length of zero is no body.
    let declared_no_body = [httparse::Header {
        name: "Content-Length",
        value: b"0, 0",
    }];
    assert!(!request_has_body_or_expect(&declared_no_body));

    // No declaration at all is no body.
    assert!(!request_has_body_or_expect(&[]));
}

#[test]
fn raw_request_finds_the_declared_length_whatever_the_field_name_says() {
    // The owner matches the field's name case-insensitively, so a
    // request that spells it in lower case declares the same length.
    let declared_body = [httparse::Header {
        name: "content-length",
        value: b"16",
    }];
    assert!(request_has_body_or_expect(&declared_body));
}

#[test]
fn raw_request_treats_a_signed_content_length_as_may_carry_a_body() {
    // The owner's grammar has no signed member, so the declaration names
    // no length and the request is treated as one that may carry a body.
    let signed = [httparse::Header {
        name: "Content-Length",
        value: b"+0",
    }];
    assert!(request_has_body_or_expect(&signed));
}

#[test]
fn raw_request_treats_conflicting_content_lengths_as_may_carry_a_body() {
    let conflicting = [httparse::Header {
        name: "Content-Length",
        value: b"0, 5",
    }];
    assert!(request_has_body_or_expect(&conflicting));
}

#[test]
fn serialized_raw_request_rewrites_host_and_strips_connection_fields() {
    let headers = [
        httparse::Header {
            name: "Host",
            value: b"public.example",
        },
        httparse::Header {
            name: "Connection",
            value: b"x-private",
        },
        httparse::Header {
            name: "X-Private",
            value: b"secret",
        },
        httparse::Header {
            name: "Proxy-Authenticate",
            value: b"Basic realm=upstream",
        },
        httparse::Header {
            name: "Proxy-Authentication-Info",
            value: b"nextnonce=nonce",
        },
        httparse::Header {
            name: "Proxy-Authorization",
            value: b"Basic dXNlcjpwYXNz",
        },
        httparse::Header {
            name: "X-End-To-End",
            value: b"kept",
        },
    ];
    let serialized =
        serialize_upstream_request_head("GET", "/path", &headers, "127.0.0.1:80", "qpx")
            .expect("serialized request");
    let text = std::str::from_utf8(serialized.as_ref()).expect("UTF-8 request");

    assert!(text.starts_with("GET /path HTTP/1.1\r\n"));
    assert!(text.contains("X-End-To-End: kept\r\n"));
    assert!(text.contains("Host: 127.0.0.1:80\r\n"));
    assert!(text.contains("Via: 1.1 qpx\r\n"));
    assert!(!text.contains("X-Private"));
    assert!(!text.contains("Connection"));
    assert!(!text.contains("Proxy-Authenticate"));
    assert!(!text.contains("Proxy-Authentication-Info"));
    assert!(!text.contains("Proxy-Authorization"));
}

#[test]
fn serialized_raw_request_writes_one_canonical_content_length_line() {
    // RFC 9110 section 8.6: a sender writes one decimal value, so a comma
    // list or a repeated field leaves as one line with the resolved
    // decimal, an already-canonical value passes through, and a request
    // that carried no field carries none on the wire. The line stays where
    // the first line that carried the field was.
    for (case, headers, expected, adjacent) in [
        (
            "comma list",
            &[
                httparse::Header {
                    name: "Content-Length",
                    value: b"42, 42",
                },
                httparse::Header {
                    name: "X-After",
                    value: b"kept",
                },
            ][..],
            &["Content-Length: 42"][..],
            Some("Content-Length: 42\r\nX-After: kept\r\n"),
        ),
        (
            "two values",
            &[
                httparse::Header {
                    name: "Content-Length",
                    value: b"42",
                },
                httparse::Header {
                    name: "Content-Length",
                    value: b"42",
                },
            ][..],
            &["Content-Length: 42"][..],
            None,
        ),
        (
            "single canonical",
            &[httparse::Header {
                name: "Content-Length",
                value: b"42",
            }][..],
            &["Content-Length: 42"][..],
            None,
        ),
        (
            "absent",
            &[httparse::Header {
                name: "X-After",
                value: b"kept",
            }][..],
            &[][..],
            None,
        ),
    ] {
        let serialized =
            serialize_upstream_request_head("GET", "/path", headers, "127.0.0.1:80", "qpx")
                .expect("serialized request");
        let text = std::str::from_utf8(serialized.as_ref()).expect("UTF-8 request");
        assert_eq!(content_length_lines(text), expected, "{case}");
        if let Some(adjacent) = adjacent {
            assert!(text.contains(adjacent), "{case}");
        }
    }
}
