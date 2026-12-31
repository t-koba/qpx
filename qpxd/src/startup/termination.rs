use anyhow::Result;

#[cfg(unix)]
pub(super) struct TerminationTrigger {
    signal: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl TerminationTrigger {
    pub(super) fn install() -> Result<Self> {
        let signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|err| anyhow::anyhow!("failed to install SIGTERM handler: {err}"))?;
        Ok(Self { signal })
    }

    pub(super) async fn recv(&mut self) -> Result<()> {
        self.signal
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("SIGTERM signal stream closed"))
    }
}

#[cfg(not(unix))]
pub(super) struct TerminationTrigger;

#[cfg(not(unix))]
impl TerminationTrigger {
    pub(super) fn install() -> Result<Self> {
        Ok(Self)
    }

    pub(super) async fn recv(&mut self) -> Result<()> {
        std::future::pending::<Result<()>>().await
    }
}
