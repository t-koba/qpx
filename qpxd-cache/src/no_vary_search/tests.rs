use super::*;

#[test]
fn empty_field_lines_do_not_create_a_policy() {
    let mut headers = Headers::new();
    let name = OrdinaryHeaderName::try_from(NAME).unwrap();
    headers.append(name.clone(), http::HeaderValue::from_bytes(b" \t").unwrap());
    headers.append(name.clone(), http::HeaderValue::from_static(""));
    assert_eq!(field_value(&headers), None);

    headers.append(name, http::HeaderValue::from_static("params=(\"ref\")"));
    assert!(Policy::parse(&field_value(&headers).unwrap()).is_none());
}

#[test]
fn comparison_path_uses_whatwg_dot_segments_only_for_valid_http_paths() {
    let key = |target: &str| {
        CacheRequestKey::from_normalized_parts("GET", "https", "example.com".into(), target.into())
    };
    assert_eq!(comparison_path(&key("/a/../b?x=1")), "/b");
    assert_eq!(comparison_path(&key("/%2e%2e/b?x=1")), "/b");
    assert_eq!(comparison_path(&key("/%61?x=1")), "/%61");
    assert_eq!(comparison_path(&key("/a//b?x=1")), "/a//b");
    assert_eq!(comparison_path(&key("/bad%2G/path?x=1")), "/bad%2G/path");
    assert_eq!(comparison_path(&key("/back\\slash?x=1")), "/back\\slash");
}

#[test]
fn strict_dictionary_and_decoded_form_names_preserve_duplicate_order() {
    for invalid in [
        "params",
        "params=?0",
        "params=(thing)",
        "except=\"x\"",
        "key-order=1",
        "key-order=(?1)",
        "params=(), except=()",
        "Params=()",
        "params=(\"x\"),",
        "params=(\"x\") broken=",
        "unknown=(",
    ] {
        assert!(Policy::parse(invalid.as_bytes()).is_none(), "{invalid}");
    }
    let replacement = Policy::parse(br#"params=("%FF")"#).unwrap();
    assert!(replacement.names.contains("\u{FFFD}"));
    assert_eq!(
        replacement.simplify("/p?%FF=ignored&keep=%FF"),
        "keep=%EF%BF%BD"
    );
    let ignore =
        Policy::parse(br#"params=("a+b" "%C3%A9" "%EF%BB%BFz" "%2B"), key-order, future=@0"#)
            .unwrap();
    assert_eq!(
        ignore.simplify("/p?b=0&a=1&a+b=old&%C3%A9=old&a=2&%EF%BB%BFz=x&%2B=x"),
        "a=1&a=2&b=0"
    );
    assert_ne!(
        ignore.simplify("/p?a=1&a=2&b=0"),
        ignore.simplify("/p?a=2&b=0&a=1")
    );
    assert_eq!(ignore.simplify("/p?z=keep&&blank"), "blank=");
    assert_eq!(
        ignore.simplify("/p?%EF%BB%BFz=x"),
        ignore.simplify("/p?z=x")
    );
    let key_order = Policy::parse(b"key-order").unwrap();
    assert_eq!(
        key_order.simplify("/p?%EE%80%80=private&%F0%90%80%80=first"),
        "%F0%90%80%80=first&%EE%80%80=private"
    );
    assert_eq!(
        key_order.simplify("/p?a=%FF"),
        key_order.simplify("/p?a=%EF%BF%BD")
    );
    for default in ["params=()", "key-order=?0", "params=(), key-order=?0"] {
        let policy = Policy::parse(default.as_bytes()).unwrap();
        assert!(policy.is_default());
        assert_ne!(policy.simplify("/p"), policy.simplify("/p?"));
        assert_ne!(policy.simplify("/p?a=%61"), policy.simplify("/p?a=a"));
        assert_ne!(policy.simplify("/p?a=1&b=2"), policy.simplify("/p?b=2&a=1"));
    }
    let except = Policy::parse(br#"except=("a" "b"), key-order, key-order=?0"#).unwrap();
    assert_eq!(except.simplify("/p?b=%20&v=ignore&a=1&a=2"), "b=+&a=1&a=2");
    assert_ne!(
        except.simplify("/p?b=+&a=1&a=2"),
        except.simplify("/p?a=1&a=2&b=+")
    );
}

#[tokio::test]
async fn oversized_path_state_stays_exact_only_and_releases_its_lock() {
    let backend = crate::tests::MockBackend::new();
    let target = CacheRequestKey::from_normalized_parts(
        "GET",
        "https",
        "test.example".into(),
        "/p?new".into(),
    );
    let primary = target.primary_hash();
    let key = index_key(&target);
    let guard = commit::lock(&backend, "ns", &primary).await.unwrap();
    let raw = vec![b'x'; MAX_INDEX_BYTES + 1];
    backend.put("ns", &key, &raw, 60).await.unwrap();
    assert!(
        Update::begin(&backend, "ns", &guard, Some(&key), None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            Update::begin(&backend, "ns", &guard, Some(&key), None),
        )
        .await
        .expect("path lease released")
        .unwrap()
        .is_none()
    );
    assert_eq!(
        backend
            .get("ns", &key)
            .await
            .unwrap()
            .map(|bytes| bytes.to_vec()),
        Some(raw)
    );
    guard.release().await.unwrap();
}

#[tokio::test]
async fn capacity_drops_no_live_conflict_silently_and_expired_rows_are_pruned() {
    let backend = crate::tests::MockBackend::new();
    let target = CacheRequestKey::from_normalized_parts(
        "GET",
        "https",
        "test.example".into(),
        "/p?new".into(),
    );
    let primary = target.primary_hash();
    let key = index_key(&target);
    let guard = commit::lock(&backend, "ns", &primary).await.unwrap();
    let now = now_millis();
    let old_expiry = now + 20_000;
    let row = |i| Member {
        variant: format!("obj:old-{i}:default"),
        target: format!("/p?id={i}"),
        method: "GET".into(),
        field: b"except=()".to_vec(),
        date: 0,
        expires: old_expiry,
    };
    let full = Index {
        members: (0..MAX_VARIANTS_PER_PRIMARY).map(row).collect(),
        ..Index::default()
    };
    backend
        .put("ns", &key, &serde_json::to_vec(&full).unwrap(), 20)
        .await
        .unwrap();
    let new = PendingMember {
        member: row(MAX_VARIANTS_PER_PRIMARY),
        ttl: 60,
    };
    let update = Update::begin(&backend, "ns", &guard, Some(&key), Some(&new))
        .await
        .unwrap()
        .unwrap();
    update.finish(&primary, &[], None, Some(new)).await.unwrap();
    let mut index = Index::decode(&backend.get("ns", &key).await.unwrap().unwrap()).unwrap();
    assert_eq!(index.members.len(), MAX_VARIANTS_PER_PRIMARY);
    assert_eq!(index.blocked_until, old_expiry);
    assert!(
        candidates(&backend, "ns", &target)
            .await
            .unwrap()
            .is_empty()
    );
    for row in &mut index.members[..MAX_VARIANTS_PER_PRIMARY - 1] {
        row.expires = now - 1;
    }
    backend
        .put("ns", &key, &serde_json::to_vec(&index).unwrap(), 60)
        .await
        .unwrap();
    let update = Update::begin(&backend, "ns", &guard, Some(&key), None)
        .await
        .unwrap()
        .unwrap();
    update.finish(&primary, &[], None, None).await.unwrap();
    let index = Index::decode(&backend.get("ns", &key).await.unwrap().unwrap()).unwrap();
    assert_eq!(index.members.len(), 1);
    assert_eq!(index.by_url.values().flatten().count(), 1);
}
