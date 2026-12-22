use super::*;

#[cfg(test)]
mod groups;

#[cfg(test)]
mod invalidation;

#[cfg(test)]
mod revalidation;

#[cfg(test)]
mod storage;

#[cfg(test)]
mod store_filters;

async fn group_members(
    backend: &MockBackend,
    policy: &CachePolicyConfig,
    label: &str,
) -> anyhow::Result<std::collections::HashMap<String, std::collections::HashSet<String>>> {
    let namespace = super::util::cache_namespace(policy, "default");
    let labels = std::collections::HashSet::from([label.to_string()]);
    let locks =
        super::groups::lock_groups(backend, namespace.as_str(), "http", "example.com", &labels)
            .await?;
    locks
        .members(
            backend,
            namespace.as_str(),
            &labels,
            super::util::now_millis(),
        )
        .await
}

fn group_response(group: &str, vary: Option<&str>) -> Response<Body> {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "public, max-age=60")
        .header("cache-groups", group)
        .header(CONTENT_LENGTH, "4");
    if let Some(vary) = vary {
        builder = builder.header(VARY, vary);
    }
    builder.body(Body::from("body")).expect("group response")
}

fn language_request(path: &str, language: &str) -> OwnerRequest<()> {
    OwnerRequest::from_http(
        http::Request::builder()
            .method(Method::GET)
            .uri(format!("http://example.com{path}"))
            .header(HOST, "example.com")
            .header("accept-language", language)
            .body(())
            .expect("request"),
    )
}

async fn lookup_is_hit(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
) -> bool {
    matches!(
        lookup(request, key, policy, backends, &test_revalidations())
            .await
            .expect("lookup"),
        LookupOutcome::Hit(_)
    )
}
