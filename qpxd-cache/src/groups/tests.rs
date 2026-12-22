use super::*;
use http::HeaderValue;

fn parse(field: &str, lines: &[&str]) -> Option<HashSet<String>> {
    let name = OrdinaryHeaderName::try_from(field).unwrap();
    let mut headers = OwnedHeaders::new();
    for line in lines {
        headers.append(name.clone(), HeaderValue::from_str(line).unwrap());
    }
    parse_group_labels(&headers, field)
}

#[test]
fn absent_field() {
    assert_eq!(parse(CACHE_GROUPS, &[]), None);
}

#[test]
fn parses_one_field_line() {
    assert_eq!(
        parse(CACHE_GROUPS, &[r#""catalog", "product,detail""#]),
        Some(HashSet::from(["catalog".into(), "product,detail".into()]))
    );
}

#[test]
fn combines_field_lines_deduplicating_strings_and_ignoring_parameters() {
    assert_eq!(
        parse(
            CACHE_GROUP_INVALIDATION,
            &[r#""catalog";future=?0"#, r#""catalog";other=7, "offers""#],
        ),
        Some(HashSet::from(["catalog".into(), "offers".into()]))
    );
}

#[test]
fn accepts_more_than_32_labels_of_32_bytes() {
    let labels: Vec<_> = (0..33).map(|i| format!("{i:032}")).collect();
    let line = labels
        .iter()
        .map(|label| format!("\"{label}\""))
        .collect::<Vec<_>>()
        .join(", ");
    assert_eq!(
        parse(CACHE_GROUPS, &[&line]),
        Some(labels.into_iter().collect())
    );
}

#[test]
fn rejects_malformed_list_instead_of_returning_partial_labels() {
    assert_eq!(
        parse(CACHE_GROUPS, &[r#""catalog""#, r#""unterminated"#]),
        None
    );
}

#[test]
fn rejects_non_string_members_instead_of_returning_partial_labels() {
    for member in ["token", "42", r#"%"display""#, r#"("nested")"#] {
        assert_eq!(
            parse(CACHE_GROUP_INVALIDATION, &[r#""catalog""#, member]),
            None,
            "accepted non-String member {member}"
        );
    }
}

#[test]
fn group_index_keys_are_scoped_by_scheme_authority_and_label() {
    assert_ne!(
        group_index_base_key("http", "example.com", "a"),
        group_index_base_key("https", "example.com", "a")
    );
    assert_ne!(
        group_index_base_key("https", "example.com", "a"),
        group_index_base_key("https", "other.example", "a")
    );
    assert_ne!(
        group_index_base_key("https", "example.com", "a"),
        group_index_base_key("https", "example.com", "b")
    );
}

#[test]
fn directory_bitmap_lists_only_populated_shards() {
    let mut directory = GroupDirectory::empty();
    directory.set_shard(0).unwrap();
    directory.set_shard(17).unwrap();
    directory.set_shard(INDEX_SHARDS - 1).unwrap();
    assert_eq!(directory.bitmap.len(), DIRECTORY_HEX_LEN);
    assert_eq!(
        directory.active_shards().unwrap(),
        [0, 17, INDEX_SHARDS - 1]
    );
    directory.clear_shard(17).unwrap();
    assert_eq!(directory.active_shards().unwrap(), [0, INDEX_SHARDS - 1]);
    directory.reset_if_expired(1);
    assert!(directory.active_shards().unwrap().is_empty());
}

#[test]
fn variant_generations_share_their_membership_shard() {
    assert_eq!(
        member_shard("obj:abc:default:generation:one"),
        member_shard("obj:abc:default:generation:two")
    );
}
