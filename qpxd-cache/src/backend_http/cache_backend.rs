//! The CacheBackend implementation over an HTTP service.

use super::*;

#[async_trait]
impl CacheBackend for HttpCacheBackend {
    async fn lock_commit(
        &self,
        namespace: &str,
        _primary: &str,
    ) -> Result<Option<Arc<dyn CommitLease>>> {
        // Namespace-wide: distinct backends/paths must not bypass coordination.
        Ok(HttpCommitLease::acquire(self, namespace)
            .await?
            .map(|lease| Arc::new(lease) as Arc<dyn CommitLease>))
    }

    async fn get(&self, namespace: &str, key: &str) -> Result<Option<bytes::Bytes>> {
        let uri = self.object_uri(namespace, key)?;
        let mut req = owner_request(Method::GET, uri, Body::empty());
        self.apply_common_headers(&mut req);

        let (status, body) = self.send_collect(req).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status != StatusCode::OK {
            return Err(anyhow!("http cache get failed with status {}", status));
        }
        Ok(Some(body))
    }

    async fn get_many(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> Result<Vec<Option<bytes::Bytes>>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let uri = self.batch_get_uri(namespace)?;
        let payload = serde_json::to_vec(&BatchGetRequest { keys })?;
        let payload_len = payload.len() as u64;
        let mut req = owner_request(Method::POST, uri, Body::from(payload));
        req.headers_mut().insert(
            ord("content-type"),
            http::HeaderValue::from_static("application/json"),
        );
        req.headers_mut().set_content_length(payload_len);
        self.apply_common_headers(&mut req);
        let (status, body) = self.send_collect(req).await?;
        if status != StatusCode::OK {
            return Err(anyhow!(
                "http cache batch get failed with status {}; backend must implement POST /v1/cache/{{namespace}}/_batch_get",
                status
            ));
        }
        let response: BatchGetResponse = serde_json::from_slice(body.as_ref())?;
        if response.values.len() != keys.len() {
            return Err(anyhow!(
                "http cache batch get returned {} values for {} keys",
                response.values.len(),
                keys.len()
            ));
        }
        response
            .values
            .into_iter()
            .map(|value| {
                value
                    .map(|encoded| BASE64.decode(encoded.as_bytes()).map(bytes::Bytes::from))
                    .transpose()
                    .map_err(Into::into)
            })
            .collect()
    }

    async fn get_object(&self, namespace: &str, key: &str) -> Result<Option<CachedBody>> {
        let uri = self.object_uri(namespace, key)?;
        let mut req = owner_request(Method::GET, uri, Body::empty());
        self.apply_common_headers(&mut req);

        let (status, body) = self.send_collect_object(req).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status != StatusCode::OK {
            return Err(anyhow!("http cache get failed with status {}", status));
        }
        Ok(Some(body))
    }

    async fn get_object_stream(
        &self,
        namespace: &str,
        key: &str,
        expected_len: u64,
        range: Option<(u64, u64)>,
    ) -> Result<Option<super::super::types::CachedBodyStream>> {
        let _permit = self
            .active
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("http cache backend operation limiter closed"))?;
        let uri = self.object_uri(namespace, key)?;
        let mut req = owner_request(Method::GET, uri, Body::empty());
        if let Some((start, end)) = range {
            req.headers_mut().insert(
                ord("range"),
                http::HeaderValue::from_str(format!("bytes={start}-{end}").as_str())?,
            );
        }
        self.apply_common_headers(&mut req);

        let uri = req.uri().clone();
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| anyhow!("cache backend request missing scheme"))?;
        let authority = uri
            .authority()
            .ok_or_else(|| anyhow!("cache backend request missing authority"))?
            .to_string();
        let authority_parsed: http::uri::Authority = authority.parse()?;
        let host = authority_parsed.host();
        let port = authority_parsed.port_u16().unwrap_or(match scheme {
            "https" => 443,
            _ => 80,
        });
        let origin = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
        *req.uri_mut() = Uri::builder().path_and_query(origin).build()?;
        *req.version_mut() = http::Version::HTTP_11;
        if !req.headers().contains_key(&ord("host")) {
            req.headers_mut().insert(
                ord("host"),
                http::HeaderValue::from_str(authority.as_str())?,
            );
        }

        let sender = self.checkout_sender(scheme, host, port).await?;
        let (resp, sender) = self
            .send_with_fresh_retry(sender, req, scheme, host, port)
            .await?;
        let expected_status = if range.is_some() {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        };
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if resp.status() != expected_status {
            return Err(anyhow!(
                "http cache get failed with status {}",
                resp.status()
            ));
        }
        let expected_body_len = range
            .map(|(start, end)| end.saturating_sub(start).saturating_add(1))
            .unwrap_or(expected_len);
        if let Some(length) = declared_response_length(resp.headers())
            && length != expected_body_len
        {
            return Ok(None);
        }
        let (mut tx, body) = Body::channel_with_capacity(16);
        let timeout_dur = self.timeout;
        let idle = self.idle.clone();
        let (done, producer_done) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut body = resp.map(Body::from).into_body();
            let mut seen = 0u64;
            let result = async {
                while let Some(chunk) = timeout(timeout_dur, body.data()).await? {
                    let chunk = chunk?;
                    seen = seen
                        .checked_add(chunk.len() as u64)
                        .ok_or_else(|| anyhow!("http cache object length overflow"))?;
                    if seen > expected_body_len {
                        return Err(anyhow!("http cache object exceeded expected length"));
                    }
                    if tx.send_data(chunk).await.is_err() {
                        return Err(anyhow!("http cache body consumer closed"));
                    }
                }
                if seen != expected_body_len {
                    return Err(anyhow!("http cache object length mismatch"));
                }
                Ok(sender)
            }
            .await;
            match result {
                Ok(sender) => recycle_sender(idle, sender).await,
                Err(_) => tx.abort(),
            }
            drop(body);
            drop(_permit);
            let _ = done.send(());
        });
        Ok(Some(
            super::super::types::CachedBodyStream::from_producer_for_backend(
                expected_body_len,
                body,
                producer_done,
            ),
        ))
    }

    async fn put(&self, namespace: &str, key: &str, value: &[u8], ttl_secs: u64) -> Result<()> {
        self.put_fenced(namespace, key, value, ttl_secs, None, None)
            .await
    }

    async fn put_fenced(
        &self,
        namespace: &str,
        key: &str,
        value: &[u8],
        ttl_secs: u64,
        token: Option<&str>,
        _fence_key: Option<&str>,
    ) -> Result<()> {
        if value.len() > self.max_object_bytes {
            return Err(anyhow!(
                "http cache put payload too large: {} > {}",
                value.len(),
                self.max_object_bytes
            ));
        }
        let uri = self.object_uri(namespace, key)?;
        let mut req = owner_request(Method::PUT, uri, Body::from(value.to_vec()));
        req.headers_mut().insert(
            ord("content-type"),
            http::HeaderValue::from_static("application/octet-stream"),
        );
        req.headers_mut().insert(
            ord("x-qpx-ttl-secs"),
            http::HeaderValue::from_str(ttl_secs.to_string().as_str())?,
        );
        self.apply_common_headers(&mut req);
        self.apply_fence_header(&mut req, token)?;

        let status = self.send_status(req).await?;
        if status != StatusCode::OK && status != StatusCode::CREATED {
            return Err(anyhow!("http cache put failed with status {}", status));
        }
        Ok(())
    }

    async fn put_object(
        &self,
        namespace: &str,
        key: &str,
        body: &CachedBody,
        ttl_secs: u64,
    ) -> Result<()> {
        if body.len() > self.max_object_bytes as u64 {
            return Err(anyhow!(
                "http cache put payload too large: {} > {}",
                body.len(),
                self.max_object_bytes
            ));
        }
        let uri = self.object_uri(namespace, key)?;
        let mut req = owner_request(Method::PUT, uri, body.to_body());
        req.headers_mut().insert(
            ord("content-type"),
            http::HeaderValue::from_static("application/octet-stream"),
        );
        req.headers_mut().set_content_length(body.len());
        req.headers_mut().insert(
            ord("x-qpx-ttl-secs"),
            http::HeaderValue::from_str(ttl_secs.to_string().as_str())?,
        );
        self.apply_common_headers(&mut req);

        let status = self.send_status(req).await?;
        if status != StatusCode::OK && status != StatusCode::CREATED {
            return Err(anyhow!("http cache put failed with status {}", status));
        }
        Ok(())
    }

    async fn put_object_stream(
        &self,
        namespace: &str,
        key: &str,
        body: Body,
        max_body_bytes: usize,
        body_read_timeout: Duration,
        ttl_secs: u64,
    ) -> Result<u64> {
        let (body, byte_count) = bounded_cache_body_stream(
            body,
            max_body_bytes.min(self.max_object_bytes),
            body_read_timeout,
        );
        let uri = self.object_uri(namespace, key)?;
        let mut req = owner_request(Method::PUT, uri, body);
        req.headers_mut().insert(
            ord("content-type"),
            http::HeaderValue::from_static("application/octet-stream"),
        );
        req.headers_mut().insert(
            ord("x-qpx-ttl-secs"),
            http::HeaderValue::from_str(ttl_secs.to_string().as_str())?,
        );
        self.apply_common_headers(&mut req);

        let status = self.send_status(req).await?;
        let len = byte_count
            .await
            .map_err(|_| anyhow!("cache body byte counter dropped"))??;
        if status != StatusCode::OK && status != StatusCode::CREATED {
            return Err(anyhow!("http cache put failed with status {}", status));
        }
        Ok(len)
    }

    async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        self.delete_fenced(namespace, key, None, None).await
    }

    async fn retire_fenced(
        &self,
        namespace: &str,
        key: &str,
        token: Option<&str>,
        fence_key: Option<&str>,
    ) -> Result<()> {
        self.delete_fenced(namespace, key, token, fence_key).await
    }

    async fn delete_fenced(
        &self,
        namespace: &str,
        key: &str,
        token: Option<&str>,
        _fence_key: Option<&str>,
    ) -> Result<()> {
        let uri = self.object_uri(namespace, key)?;
        let mut req = owner_request(Method::DELETE, uri, Body::empty());
        self.apply_common_headers(&mut req);
        self.apply_fence_header(&mut req, token)?;
        let status = self.send_status(req).await?;
        if status != StatusCode::OK
            && status != StatusCode::NO_CONTENT
            && status != StatusCode::NOT_FOUND
        {
            return Err(anyhow!("http cache delete failed with status {}", status));
        }
        Ok(())
    }
}
