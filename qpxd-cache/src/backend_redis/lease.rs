//! Redis commit leases: acquisition, heartbeat, validation and release.

use super::*;

/// A namespace-wide writer lease backed by Redis `SET NX PX` and an atomic
/// compare-and-delete. The bounded expiry prevents a crashed writer from
/// blocking the fleet forever; publication re-checks ownership before its
/// critical section, and release is always fenced by the holder token.
pub(super) struct RedisCommitLease {
    pub(super) client: Arc<RedisClient>,
    pub(super) key: String,
    pub(super) token: String,
    pub(super) ttl: Duration,
    pub(super) renewal_interval: Duration,
    pub(super) released: AtomicBool,
    pub(super) revoked: Arc<AtomicBool>,
    pub(super) stop: Arc<Notify>,
}

impl RedisCommitLease {
    pub(super) async fn acquire(client: Arc<RedisClient>, namespace: &str) -> Result<Self> {
        let token = format!("{}:{}", std::process::id(), uuid::Uuid::new_v4());
        let key = format!("qpx:writer-lock:{}", namespace);
        // Own the cleanup token before sending the conditional create, so a
        // lost reply or a cancelled future can still release this exact lease.
        let candidate = Self {
            client: client.clone(),
            key: key.clone(),
            token: token.clone(),
            ttl: client.writer_lease_ttl,
            renewal_interval: client.writer_lease_renewal,
            released: AtomicBool::new(false),
            revoked: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(Notify::new()),
        };
        // Process-local commits are already serialized by commit::lock. Only a
        // genuinely held cross-client lease should make an operation wait.
        let deadline = std::time::Instant::now() + client.timeout.max(Duration::from_millis(250));
        loop {
            let mut stream = client.checkout().await?;
            let cmd = encode_command(&[
                b"SET".to_vec(),
                key.clone().into_bytes(),
                token.clone().into_bytes(),
                b"NX".to_vec(),
                b"PX".to_vec(),
                client.writer_lease_ttl.as_millis().to_string().into_bytes(),
            ]);
            let result = async {
                timeout(client.timeout, stream.stream.write_all(&cmd)).await??;
                read_set_nx(&mut stream, client.timeout).await
            }
            .await;
            if result.is_ok() {
                client.recycle(stream).await;
            }
            let created = match result {
                Ok(created) => created,
                Err(err) => {
                    // SET NX may have succeeded before the reply was lost.
                    let _ = candidate.release().await;
                    return Err(err);
                }
            };
            if created {
                candidate.start_heartbeat();
                return Ok(candidate);
            }
            if std::time::Instant::now() >= deadline {
                let err = anyhow!(
                    "redis cache namespace {} already has an active writer (lock key {})",
                    namespace,
                    key
                );
                let _ = candidate.release().await;
                return Err(err);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

pub(super) async fn release_redis_lease(
    client: Arc<RedisClient>,
    key: String,
    token: String,
) -> Result<()> {
    // Ownership is checked inside Redis: an expired/replaced token can never
    // release a lease belonging to a different client.
    const RELEASE: &[u8] = b"if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end";
    let cmd = encode_command(&[
        b"EVAL".to_vec(),
        RELEASE.to_vec(),
        b"1".to_vec(),
        key.into_bytes(),
        token.into_bytes(),
    ]);
    let mut stream = client.checkout().await?;
    let result = async {
        timeout(client.timeout, stream.stream.write_all(&cmd)).await??;
        read_integer(&mut stream, client.timeout).await?;
        Ok(())
    }
    .await;
    if result.is_ok() {
        client.recycle(stream).await;
    }
    result
}

impl RedisCommitLease {
    pub(super) fn start_heartbeat(&self) {
        let client = self.client.clone();
        let key = self.key.clone();
        let token = self.token.clone();
        crate::util::spawn_lease_heartbeat(
            self.ttl,
            self.renewal_interval,
            self.revoked.clone(),
            self.stop.clone(),
            move |ttl| {
                let client = client.clone();
                let key = key.clone();
                let token = token.clone();
                async move { renew_redis_lease(&client, &key, &token, ttl).await }
            },
        );
    }
}

pub(super) async fn renew_redis_lease(
    client: &Arc<RedisClient>,
    key: &str,
    token: &str,
    ttl: Duration,
) -> Result<()> {
    // A renewal can only extend the caller's own token. A reclaimed token
    // cannot be revived, so a lost lease is never silently resurrected.
    const RENEW: &[u8] = b"if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) else return 0 end";
    let cmd = encode_command(&[
        b"EVAL".to_vec(),
        RENEW.to_vec(),
        b"1".to_vec(),
        key.as_bytes().to_vec(),
        token.as_bytes().to_vec(),
        ttl.as_millis().to_string().into_bytes(),
    ]);
    let mut stream = client.checkout().await?;
    let result = async {
        timeout(client.timeout, stream.stream.write_all(&cmd)).await??;
        let renewed = read_integer(&mut stream, client.timeout).await?;
        if renewed == 1 {
            Ok(())
        } else {
            Err(anyhow!(
                "redis cache writer lease for {} was not renewed (script returned {})",
                token,
                renewed
            ))
        }
    }
    .await;
    if result.is_ok() {
        client.recycle(stream).await;
    }
    result
}

#[async_trait]
impl CommitLease for RedisCommitLease {
    fn covers_namespace(&self) -> bool {
        true
    }

    fn fence_token(&self) -> Option<&str> {
        Some(&self.token)
    }

    fn fence_key(&self) -> Option<&str> {
        Some(&self.key)
    }

    async fn release(&self) -> Result<()> {
        self.stop.notify_one();
        release_redis_lease(self.client.clone(), self.key.clone(), self.token.clone()).await?;
        self.released.store(true, Ordering::Release);
        Ok(())
    }

    async fn validate(&self) -> Result<()> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(anyhow!(
                "redis cache writer lease for {} was not renewed and is no longer held",
                self.token
            ));
        }
        let cmd = encode_command(&[b"GET".to_vec(), self.key.clone().into_bytes()]);
        let current = self
            .client
            .run(async |stream| {
                timeout(self.client.timeout, stream.stream.write_all(&cmd)).await??;
                read_bulk_string(
                    stream,
                    self.client.timeout,
                    self.client.max_object_bytes_for_lease(),
                )
                .await
            })
            .await?;
        if current.as_deref() == Some(self.token.as_bytes()) {
            return Ok(());
        }
        Err(anyhow!(
            "redis cache writer lease for {} is no longer held (lock key {})",
            self.token,
            self.key
        ))
    }
}

impl Drop for RedisCommitLease {
    fn drop(&mut self) {
        if self.released.load(Ordering::Acquire) {
            return;
        }
        self.stop.notify_one();
        // Cancellation happens in an async context, so cannot block on I/O.
        // A detached compare-and-delete is safe and idempotent.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let client = self.client.clone();
            let key = self.key.clone();
            let token = self.token.clone();
            handle.spawn(async move {
                let _ = release_redis_lease(client, key, token).await;
            });
        }
    }
}
