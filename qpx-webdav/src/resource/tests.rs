use super::*;

#[test]
fn raw_delimiters_are_distinct_from_decoded_path_data() {
    assert_eq!(ResourceId::parse("/a?b").unwrap().as_str(), "/a");
    assert_eq!(ResourceId::parse("/a#b").unwrap().as_str(), "/a");
    assert_eq!(ResourceId::parse("/a%3Fb").unwrap().as_str(), "/a?b");
    assert_eq!(ResourceId::parse("/a%23b").unwrap().as_str(), "/a#b");
}

#[test]
fn deserialize_rejects_noncanonical_resource_paths() {
    for path in [
        "/../outside.txt",
        "/a/../../outside.txt",
        "",
        "outside.txt",
        "../outside.txt",
        "//outside.txt",
        "/a//b",
        "/a/",
        "/.",
        "/a/./b",
        "/a/..",
        "/a\\b",
        "/a\0b",
        "/a\nb",
        "/a\u{7f}b",
        "/a\u{85}b",
    ] {
        let json = serde_json::to_string(path).unwrap();
        assert!(
            serde_json::from_str::<ResourceId>(&json).is_err(),
            "accepted noncanonical path {path:?}"
        );
    }
    // JSON escapes must not hide traversal from canonical validation.
    assert!(serde_json::from_str::<ResourceId>(r#""/\u002e\u002e/outside.txt""#).is_err());
}

#[test]
fn serialized_resource_ids_roundtrip_without_percent_decoding() {
    for input in [
        "/",
        "/a//./b/",
        "/%E6%96%87%E6%9B%B8",
        "/%252e/%252f/%252e%252e/outside.txt",
        "/%253f/%2523/%255c/%2500/%250a/%25/not%25hex",
    ] {
        let resource = ResourceId::parse(input).unwrap();
        let json = serde_json::to_string(&resource).unwrap();
        let restored: ResourceId = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.as_str(), resource.as_str());
        assert_eq!(restored, resource);
    }
    let resource = ResourceId::parse("/%252e/%252f").unwrap();
    assert_eq!(resource.as_str(), "/%2e/%2f");
}

#[test]
fn deserialized_resource_cannot_overwrite_a_filesystem_sibling() {
    use crate::{FileSystemDataStore, WebDavDataStore};

    let directory = tempfile::tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path().join("root")).unwrap();
    let sentinel = directory.path().join("outside.txt");
    std::fs::write(&sentinel, b"sentinel").unwrap();

    let attempt = serde_json::from_str::<ResourceId>(r#""/../outside.txt""#)
        .map_err(anyhow::Error::from)
        .and_then(|resource| store.put(&resource, b"overwritten", None));
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"sentinel");
    assert!(attempt.is_err());

    // Percent sequences in serialized canonical paths are literal filenames,
    // not another opportunity for URL decoding or traversal.
    let literal: ResourceId = serde_json::from_str(r#""/%2e%2e/outside.txt""#).unwrap();
    let parent = literal.parent().unwrap();
    store.create_collection(&parent).unwrap();
    store.put(&literal, b"inside", None).unwrap();
    assert_eq!(store.read(&literal).unwrap(), b"inside".as_slice());
    assert_eq!(
        std::fs::read(store.root().join("%2e%2e/outside.txt")).unwrap(),
        b"inside"
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"sentinel");
}

#[test]
fn ancestor_or_same_checks_segment_boundaries() {
    let parent = ResourceId::parse("/a").unwrap();
    assert!(parent.is_ancestor_or_same(&ResourceId::parse("/a").unwrap()));
    assert!(parent.is_ancestor_or_same(&ResourceId::parse("/a/b").unwrap()));
    assert!(parent.is_ancestor_or_same(&ResourceId::parse("/a/b/c").unwrap()));
    assert!(!parent.is_ancestor_or_same(&ResourceId::parse("/ab").unwrap()));
    assert!(!parent.is_ancestor_or_same(&ResourceId::parse("/b").unwrap()));
    assert!(!parent.is_ancestor_or_same(&ResourceId::parse("/").unwrap()));

    let root = ResourceId::root();
    assert!(root.is_ancestor_or_same(&ResourceId::parse("/").unwrap()));
    assert!(root.is_ancestor_or_same(&parent));
    assert!(!parent.is_ancestor_or_same(&root));
}

#[test]
fn canonicalizes_resource_paths_and_rejects_traversal() {
    assert_eq!(ResourceId::parse("/a//b").unwrap().as_str(), "/a/b");
    assert_eq!(
        ResourceId::parse("/%E6%96%87%E6%9B%B8").unwrap().as_str(),
        "/文書"
    );
    assert!(ResourceId::parse("/a/%2e%2e/secret").is_err());
    assert!(ResourceId::parse("/a%2fb/../secret").is_err());
    assert!(ResourceId::parse("/a\\b").is_err());
}

#[test]
fn parse_keeps_encoded_url_delimiters_as_literal_path_data() {
    assert_eq!(
        ResourceId::parse("/report%23draft.txt").unwrap().as_str(),
        "/report#draft.txt"
    );
    assert_eq!(
        ResourceId::parse("/report%3Fdraft.txt").unwrap().as_str(),
        "/report?draft.txt"
    );
}

#[test]
fn parse_strips_raw_query_and_fragment_delimiters() {
    assert_eq!(
        ResourceId::parse("/report.txt?version=1").unwrap().as_str(),
        "/report.txt"
    );
    assert_eq!(
        ResourceId::parse("/report.txt#section").unwrap().as_str(),
        "/report.txt"
    );
}

#[test]
fn literal_delimiter_names_roundtrip_through_serialization() {
    let resource = ResourceId::from_literal("/a#b/c?d").unwrap();
    assert_eq!(resource.as_str(), "/a#b/c?d");
    let json = serde_json::to_string(&resource).unwrap();
    let restored: ResourceId = serde_json::from_str(&json).unwrap();
    assert_eq!(restored, resource);
}
