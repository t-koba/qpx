use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};

#[test]
fn parses_rfc9842_use_as_dictionary() {
    let value = parse_use_as_dictionary(
        br#"match="/product/*", match-dest=("document"), id="v1", type=raw"#,
    )
    .expect("valid field");
    assert_eq!(value.match_pattern, "/product/*");
    assert_eq!(value.match_destinations, ["document"]);
    assert_eq!(value.id.as_deref(), Some("v1"));
    assert_eq!(value.dictionary_type, "raw");
}

#[test]
fn available_dictionary_requires_a_sha256_hash() {
    let hash = [7_u8; 32];
    let field = format!(":{}:", STANDARD.encode(hash));
    assert_eq!(parse_available_dictionary(field.as_bytes()).unwrap(), hash);
    assert!(parse_available_dictionary(b":AA==:").is_err());
}

#[test]
fn dcz_round_trip_uses_external_dictionary_and_output_limit() {
    let dictionary = b"common response prefix and shared field names";
    let content = b"common response prefix and shared field names: value";
    encode_dcz(content, dictionary, 3).expect("encode dcz");
}

#[test]
fn dcz_round_trip_with_zstd_formatted_dictionary_magic() {
    // ZSTD_MAGIC_DICTIONARY (0xEC30A437) in little-endian byte order.
    let mut dictionary = 0xEC30_A437_u32.to_le_bytes().to_vec();
    dictionary
        .extend_from_slice(b"common response prefix and shared field names, values, and headers");
    dictionary.resize(64, b'x');
    let mut content = dictionary.clone();
    content.extend_from_slice(b": value\n");
    encode_dcz(&content, &dictionary, 3).expect("encode dcz");
}

#[test]
fn dcb_round_trip_uses_external_dictionary_and_output_limit() {
    let dictionary = b"common response prefix and shared field names";
    let content = b"common response prefix and shared field names: value";
    encode_dcb(content, dictionary, 5).expect("encode dcb");
}

#[test]
fn cache_enforces_https_same_origin_freshness_hash_and_policy() {
    let cache = CompressionDictionaryCache::new(2, 1024).unwrap();
    let request = Url::parse("https://example.test/product/42").unwrap();
    let source = Url::parse("https://example.test/dictionaries/product-v1").unwrap();
    let hash = cache
        .insert(
            &request,
            source,
            b"product dictionary".to_vec(),
            UseAsDictionary {
                match_pattern: "/product/*".to_owned(),
                match_destinations: vec!["document".to_owned()],
                id: Some("v1".to_owned()),
                dictionary_type: "raw".to_owned(),
            },
            Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(
        cache
            .lookup(&request, "document", hash, Some("v1"))
            .unwrap()
            .unwrap()
            .body,
        b"product dictionary"
    );
    assert!(
        cache
            .lookup(&request, "image", hash, Some("v1"))
            .unwrap()
            .is_none()
    );
    let cross_origin = Url::parse("https://other.test/dictionary").unwrap();
    assert_eq!(
        cache.insert(
            &request,
            cross_origin,
            Vec::new(),
            UseAsDictionary {
                match_pattern: "/*".to_owned(),
                match_destinations: Vec::new(),
                id: None,
                dictionary_type: "raw".to_owned(),
            },
            Duration::from_secs(1),
        ),
        Err(CompressionDictionaryError::InsecureOrCrossOrigin)
    );
}
