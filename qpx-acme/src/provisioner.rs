use crate::{AcmeResult, AcmeRuntime};
use anyhow::{Context, Result, anyhow};
use instant_acme::{
    Account, AccountCredentials, CertificateIdentifier, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use qpx_core::config::{AcmeConfig, Config};
use qpx_core::tls::{load_cert_chain, load_private_key};
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair};
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
#[cfg(windows)]
use tokio::process::Command;
use tokio::time::sleep;
use tracing::{info, warn};

const POST_ISSUANCE_DEFERRAL: Duration = Duration::from_secs(24 * 3600);
const POST_ISSUANCE_EXPIRY_MARGIN: Duration = Duration::from_secs(3600);
const MANAGER_PASS_INTERVAL: Duration = Duration::from_secs(3600);
const MANAGER_WAKEUP_MIN_DELAY: Duration = Duration::from_millis(1);
// RFC 9773 section 4.3.2: Retry-After is both the minimum and maximum poll
// interval, so pathological values are clamped rather than trusted.
const ARI_POLL_FLOOR: Duration = Duration::from_secs(60);
const ARI_POLL_CEILING: Duration = Duration::from_secs(24 * 3600);
const ARI_ERROR_BACKOFF_INITIAL: Duration = Duration::from_secs(300);
const ARI_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(6 * 3600);

/// Per-SNI renewal deferrals. One owner for the post-issuance reprieve and the
/// failure backoff keeps their deadlines, expiry and retention on one rule.
#[derive(Default)]
pub(crate) struct Deferrals {
    issuance: HashMap<String, SystemTime>,
    // The streak outlives the deadline: the next attempt backs off further.
    failure: HashMap<String, (SystemTime, u32)>,
}

impl Deferrals {
    fn next_deadline(&self) -> Option<SystemTime> {
        let failure = self.failure.values().map(|(until, _)| *until);
        self.issuance.values().copied().chain(failure).min()
    }

    // The manager pass owns expiry, including for SNIs no longer configured.
    fn sweep(&mut self, now: SystemTime) {
        self.issuance.retain(|_, deadline| *deadline > now);
    }

    fn retain_desired(&mut self, desired: &HashSet<String>) {
        self.failure.retain(|sni, _| desired.contains(sni));
    }

    fn issuance_active(&mut self, sni: &str, now: SystemTime) -> bool {
        let key = sni.to_ascii_lowercase();
        match self.issuance.get(&key) {
            Some(&deadline) if deadline > now => true,
            Some(_) => {
                self.issuance.remove(&key);
                false
            }
            None => false,
        }
    }

    fn record_issuance(&mut self, sni: &str, deadline: SystemTime) {
        self.issuance.insert(sni.to_ascii_lowercase(), deadline);
    }

    fn failure_active(&self, sni: &str, now: SystemTime) -> bool {
        self.failure
            .get(&sni.to_ascii_lowercase())
            .is_some_and(|(until, _)| *until > now)
    }

    fn record_failure(&mut self, sni: &str, now: SystemTime, initial: Duration, max: Duration) {
        let key = sni.to_ascii_lowercase();
        let streak = self
            .failure
            .get(&key)
            .map_or(1, |&(_, streak)| streak.saturating_add(1));
        let Some(until) = now.checked_add(failure_backoff_for_streak(initial, max, streak)) else {
            warn!(sni = %sni, "acme failure backoff exceeds the clock range");
            return;
        };
        self.failure.insert(key, (until, streak));
    }

    fn clear_failure(&mut self, sni: &str) {
        self.failure.remove(&sni.to_ascii_lowercase());
    }
}

/// Per-SNI renewal schedules fetched from the directory's `renewalInfo`
/// endpoint (RFC 9773). One owner for the CA-suggested window, the poll
/// deadline and the error backoff keeps renewal decisions on a single state.
#[derive(Default)]
pub(crate) struct AriSchedules {
    entries: HashMap<String, AriSchedule>,
    unsupported: bool,
}

#[derive(Clone, Copy)]
struct AriSchedule {
    renew_at: Option<SystemTime>,
    next_poll: SystemTime,
    failures: u32,
}

impl AriSchedules {
    fn renew_at(&self, sni: &str) -> Option<SystemTime> {
        self.entries
            .get(&sni.to_ascii_lowercase())
            .and_then(|schedule| schedule.renew_at)
    }

    fn poll_due(&self, sni: &str, now: SystemTime) -> bool {
        self.entries
            .get(&sni.to_ascii_lowercase())
            .is_none_or(|schedule| now >= schedule.next_poll)
    }

    fn record_window(
        &mut self,
        sni: &str,
        renew_at: SystemTime,
        retry_after: Duration,
        now: SystemTime,
    ) {
        let key = sni.to_ascii_lowercase();
        let failures = self
            .entries
            .get(&key)
            .map_or(0, |schedule| schedule.failures);
        self.entries.insert(
            key,
            AriSchedule {
                renew_at: Some(renew_at),
                next_poll: now + retry_after.clamp(ARI_POLL_FLOOR, ARI_POLL_CEILING),
                failures,
            },
        );
    }

    fn record_failure(&mut self, sni: &str, now: SystemTime) {
        let key = sni.to_ascii_lowercase();
        let previous = self.entries.get(&key).copied();
        let failures = previous.map_or(1, |schedule| schedule.failures.saturating_add(1));
        self.entries.insert(
            key,
            AriSchedule {
                renew_at: previous.and_then(|schedule| schedule.renew_at),
                next_poll: now
                    + failure_backoff_for_streak(
                        ARI_ERROR_BACKOFF_INITIAL,
                        ARI_ERROR_BACKOFF_MAX,
                        failures,
                    ),
                failures,
            },
        );
    }

    fn record_unsupported(&mut self) {
        self.unsupported = true;
        self.entries.clear();
    }

    fn is_unsupported(&self) -> bool {
        self.unsupported
    }

    fn clear(&mut self, sni: &str) {
        self.entries.remove(&sni.to_ascii_lowercase());
    }

    fn retain_desired(&mut self, desired: &HashSet<String>) {
        self.entries.retain(|sni, _| desired.contains(sni));
    }

    /// The next future instant with ARI work. A deadline that is already past
    /// is consumed by the current pass (a poll or a renewal attempt), and a
    /// suppressed renewal is paced by the deferral deadlines, so counting it
    /// here would only spin the manager.
    fn next_deadline(&self, now: SystemTime) -> Option<SystemTime> {
        self.entries
            .values()
            .flat_map(|schedule| {
                schedule
                    .renew_at
                    .into_iter()
                    .chain([schedule.next_poll])
                    .filter(|deadline| *deadline > now)
            })
            .min()
    }
}

fn deferrals(state: &AcmeRuntime) -> std::sync::MutexGuard<'_, Deferrals> {
    state
        .deferrals
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn ari(state: &AcmeRuntime) -> std::sync::MutexGuard<'_, AriSchedules> {
    state
        .ari
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn failure_backoff_for_streak(initial: Duration, max: Duration, streak: u32) -> Duration {
    let mut backoff = initial;
    for _ in 1..streak {
        if backoff >= max {
            break;
        }
        backoff = backoff.saturating_mul(2);
    }
    backoff.min(max)
}

// An active deferral is the manager's next deadline: sleeping a full interval past
// it would suppress the pass that makes the deferred renewal effective. Due and
// expired deadlines wake on the next pass with a positive delay to avoid spinning;
// a deadline that became due during a pass must not be omitted from this wakeup.
fn manager_pass_delay(state: &AcmeRuntime, now: SystemTime) -> Duration {
    let deferral_deadline = deferrals(state).next_deadline();
    let ari_deadline = ari(state).next_deadline(now);
    let Some(deadline) = deferral_deadline.into_iter().chain(ari_deadline).min() else {
        return MANAGER_PASS_INTERVAL;
    };
    match deadline.duration_since(now) {
        Ok(remaining) if remaining < MANAGER_PASS_INTERVAL => {
            remaining.max(MANAGER_WAKEUP_MIN_DELAY)
        }
        Ok(_) => MANAGER_PASS_INTERVAL,
        Err(_) => MANAGER_WAKEUP_MIN_DELAY,
    }
}

/// Runs the ACME account and certificate renewal manager.
pub async fn run_manager(state: Arc<AcmeRuntime>) -> AcmeResult<()> {
    if !state.tos_agreed {
        return Err(
            anyhow!("acme.terms_of_service_agreed must be true when acme.enabled=true").into(),
        );
    }

    let mut account: Option<Account> = None;
    loop {
        // The deferral writer runs on successful issuance; the manager pass is the
        // matching owner of expired entries, even for SNIs no longer configured.
        let now = SystemTime::now();
        deferrals(state.as_ref()).sweep(now);
        // Retention is config-driven and must not depend on account availability:
        // a failing account init must not pin certificates or failure backoffs for
        // retired SNIs. Failure entries keep their streak until the next attempt.
        let current_operational = state
            .operational_config_provider
            .current_operational_config();
        let snis = desired_acme_snis(current_operational.as_ref());
        let desired: HashSet<String> = snis.iter().cloned().collect();
        deferrals(state.as_ref()).retain_desired(&desired);
        ari(state.as_ref()).retain_desired(&desired);
        state.store.retain_snis(&desired);
        #[cfg(feature = "http3")]
        state.quic_store.retain_snis(&desired);

        let acct = match account.take() {
            Some(a) => a,
            None => {
                // Serving valid local material must not wait on CA account
                // availability or on a post-issuance deferral: a pair restored
                // after startup is loaded by the validating loader directly.
                // Renewal due is decided only after an account exists; failure
                // backoffs and order eligibility are left untouched here.
                for sni in &snis {
                    if let Err(err) = load_cert_into_store(state.as_ref(), sni) {
                        warn!(sni = %sni, error = ?err, "failed to load local acme cert while account init is pending");
                    }
                }
                match load_or_create_account(state.as_ref()).await {
                    Ok(a) => {
                        // Account init may have awaited the CA while the operator changed
                        // the configured SNI set. Recache the account and re-read config
                        // (including retention) before any post-init issuance.
                        account = Some(a);
                        continue;
                    }
                    Err(err) => {
                        warn!(error = ?err, "acme account init failed; retrying");
                        sleep(Duration::from_secs(30)).await;
                        continue;
                    }
                }
            }
        };

        for sni in snis {
            refresh_ari(state.as_ref(), &acct, &sni, SystemTime::now()).await;
            if let Err(err) =
                ensure_certificate_if_eligible(state.as_ref(), &acct, &sni, SystemTime::now).await
            {
                warn!(sni = %sni, error = ?err, "acme certificate ensure failed");
            }
        }

        account = Some(acct);
        sleep(manager_pass_delay(state.as_ref(), SystemTime::now())).await;
    }
}
pub(crate) fn acme_directory_url(acme: &AcmeConfig) -> Result<String> {
    acme.directory_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("acme.directory_url must be set when acme.enabled=true"))
}

fn desired_acme_snis(config: &Config) -> Vec<String> {
    let mut snis = HashSet::new();
    for reverse_edges in config.reverse_edge_configs() {
        let Some(tls) = reverse_edges.tls.as_ref() else {
            continue;
        };
        for cert in &tls.certificates {
            let cert_path = cert.cert.as_deref().unwrap_or("").trim();
            let key_path = cert.key.as_deref().unwrap_or("").trim();
            if cert_path.is_empty() && key_path.is_empty() {
                snis.insert(cert.sni.to_ascii_lowercase());
            }
        }
    }
    let mut out = snis.into_iter().collect::<Vec<_>>();
    out.sort();
    out
}

fn cert_paths_for_sni(state: &AcmeRuntime, sni: &str) -> (PathBuf, PathBuf) {
    let dir = state.certs_dir.join(sanitize_sni(sni));
    (dir.join("cert.pem"), dir.join("key.pem"))
}

pub(crate) fn preload_certs(state: &AcmeRuntime) -> Result<()> {
    let current_operational = state
        .operational_config_provider
        .current_operational_config();
    for sni in desired_acme_snis(current_operational.as_ref()) {
        if let Err(err) = load_cert_into_store(state, &sni) {
            warn!(sni = %sni, error = ?err, "failed to preload acme cert (will retry later)");
        }
    }
    Ok(())
}

fn load_cert_into_store(state: &AcmeRuntime, sni: &str) -> Result<bool> {
    let (cert_path, key_path) = cert_paths_for_sni(state, sni);
    if !cert_path.exists() || !key_path.exists() {
        return Ok(false);
    }
    let chain = load_cert_chain(&cert_path)?;
    load_cert_into_store_from_chain(state, sni, chain)
}

fn load_cert_into_store_from_chain(
    state: &AcmeRuntime,
    sni: &str,
    chain: Vec<CertificateDer<'static>>,
) -> Result<bool> {
    let (_, key_path) = cert_paths_for_sni(state, sni);
    let (not_before, not_after) = leaf_validity(&chain, sni)?;
    let now = SystemTime::now();
    if now < not_before {
        return Err(anyhow!("ACME certificate for {sni} is not yet valid"));
    }
    if now >= not_after {
        return Err(anyhow!("ACME certificate for {sni} has expired"));
    }
    #[cfg(feature = "http3")]
    let quic_chain = chain.clone();
    let key = load_private_key(&key_path)?;
    let signing_key = any_supported_type(&key).map_err(|_| anyhow!("unsupported key"))?;
    let certified = CertifiedKey::new(chain, signing_key);
    certified
        .keys_match()
        .with_context(|| format!("invalid ACME TLS certificate/key pair for {sni}"))?;
    #[cfg(feature = "http3")]
    let quic_certified = {
        let signing_key = quinn::rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
            .map_err(|_| anyhow!("unsupported key"))?;
        let certified = quinn::rustls::sign::CertifiedKey::new(quic_chain, signing_key);
        certified
            .keys_match()
            .with_context(|| format!("invalid ACME QUIC certificate/key pair for {sni}"))?;
        certified
    };

    // Prepare and validate both representations before replacing either last-known-good pair.
    state.store.upsert(sni.to_string(), Arc::new(certified));
    #[cfg(feature = "http3")]
    state
        .quic_store
        .upsert(sni.to_string(), Arc::new(quic_certified));
    Ok(true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReuseDecision {
    Reusable,
    Due,
    Unusable,
}

// A not-due leaf alone is insufficient: an interrupted write may have replaced only its key.
fn reuse_decision_at(state: &AcmeRuntime, sni: &str, now: SystemTime) -> Result<ReuseDecision> {
    let (cert_path, key_path) = cert_paths_for_sni(state, sni);
    if !cert_path.exists() || !key_path.exists() {
        return Ok(ReuseDecision::Unusable);
    }
    let (not_before, not_after) = read_leaf_validity(&cert_path)?;
    if now < not_before {
        return Ok(ReuseDecision::Unusable);
    }
    if should_renew_at(
        not_before,
        not_after,
        state.renew_before_days,
        ari(state).renew_at(sni),
        now,
    )? {
        return Ok(ReuseDecision::Due);
    }
    if load_cert_into_store(state, sni)? {
        Ok(ReuseDecision::Reusable)
    } else {
        Ok(ReuseDecision::Unusable)
    }
}

// A due leaf gets one bounded reprieve after a successful issuance if the pair on disk
// is still usable. Any validation failure falls through to the normal recovery path.
fn reuse_or_deferred_certificate(state: &AcmeRuntime, sni: &str, now: SystemTime) -> Result<bool> {
    match reuse_decision_at(state, sni, now)? {
        ReuseDecision::Reusable => Ok(true),
        ReuseDecision::Due => Ok(deferred_due_pair_is_usable(state, sni, now)),
        ReuseDecision::Unusable => Ok(false),
    }
}

fn deferred_due_pair_is_usable(state: &AcmeRuntime, sni: &str, now: SystemTime) -> bool {
    if !deferrals(state).issuance_active(sni, now) {
        return false;
    }
    match load_cert_into_store(state, sni) {
        Ok(usable) => usable,
        Err(err) => {
            warn!(sni = %sni, error = ?err, "deferred acme certificate is unusable; renewing");
            false
        }
    }
}

// Records a post-success deferral only for leaves that are already due on receipt.
fn record_issuance_deferral(
    state: &AcmeRuntime,
    sni: &str,
    cert_path: &Path,
    now: SystemTime,
) -> Result<()> {
    let (not_before, not_after) = read_leaf_validity(cert_path)?;
    if !should_renew_at(
        not_before,
        not_after,
        state.renew_before_days,
        ari(state).renew_at(sni),
        now,
    )? {
        return Ok(());
    }
    let deadline = now
        .checked_add(POST_ISSUANCE_DEFERRAL)
        .zip(not_after.checked_sub(POST_ISSUANCE_EXPIRY_MARGIN))
        .map(|(day, expiry)| day.min(expiry));
    let Some(deadline) = deadline else {
        return Ok(());
    };
    if deadline <= now {
        return Ok(());
    }
    deferrals(state).record_issuance(sni, deadline);
    Ok(())
}

/// Rejects a stored account recorded for another ACME directory.
///
/// `account.json` records the directory it was enrolled with, and instant-acme
/// restores the client from that record. Loading it while a different
/// `acme.directory_url` is configured would silently keep ordering from the old
/// CA, so the mismatch is reported instead. Credentials without a recorded
/// directory keep restoring through their cached endpoint URLs.
fn ensure_account_directory(
    path: &Path,
    configured: &str,
    stored: &serde_json::Value,
) -> Result<()> {
    let configured = configured.trim_end_matches('/');
    let Some(directory) = stored
        .get("directory")
        .and_then(|directory| directory.as_str())
    else {
        return Ok(());
    };
    if directory.trim_end_matches('/') == configured {
        return Ok(());
    }
    Err(anyhow!(
        "acme account {} was enrolled with {directory}, but acme.directory_url is \
         {configured}; remove the account file to enroll with the configured directory",
        path.display()
    ))
}

async fn load_or_create_account(state: &AcmeRuntime) -> Result<Account> {
    if let Ok(data) = fs::read(&state.account_path)
        && !data.is_empty()
    {
        let stored: serde_json::Value = serde_json::from_slice(&data)
            .with_context(|| format!("invalid acme account {}", state.account_path.display()))?;
        ensure_account_directory(&state.account_path, &state.directory_url, &stored)?;
        let credentials: AccountCredentials = serde_json::from_value(stored)
            .with_context(|| format!("invalid acme account {}", state.account_path.display()))?;
        let builder = account_builder().with_context(|| "acme client init failed")?;
        return builder
            .from_credentials(credentials)
            .await
            .with_context(|| "failed to load acme account credentials");
    }

    let contact = state
        .contact_email
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|email| vec![format!("mailto:{email}")])
        .unwrap_or_default();
    let contact_refs: Vec<&str> = contact.iter().map(String::as_str).collect();
    let new_account = NewAccount {
        contact: &contact_refs,
        terms_of_service_agreed: state.tos_agreed,
        only_return_existing: false,
    };
    let builder = account_builder().with_context(|| "acme client init failed")?;
    let (account, credentials) = builder
        .create(&new_account, state.directory_url.clone(), None)
        .await
        .with_context(|| "acme account create failed")?;

    let serialized = serde_json::to_vec_pretty(&credentials)?;
    write_bytes_file(&state.account_path, &serialized, 0o600)
        .with_context(|| format!("failed to write {}", state.account_path.display()))?;
    Ok(account)
}

fn account_builder() -> Result<instant_acme::AccountBuilder> {
    if let Some(root) = std::env::var_os("QPX_ACME_ROOT_CERT") {
        let path = std::path::PathBuf::from(root);
        return Account::builder_with_root(path).map_err(Into::into);
    }
    Account::builder().map_err(Into::into)
}

/// Validates and loads a persisted pair without contacting the CA.
/// A successful reuse clears the failure streak; unusable material is
/// reported by the existing loader and falls through to the order path.
fn reuse_local_certificate(state: &AcmeRuntime, sni: &str, now: SystemTime) -> bool {
    match reuse_or_deferred_certificate(state, sni, now) {
        Ok(true) => {
            deferrals(state).clear_failure(sni);
            true
        }
        Ok(false) => false,
        Err(err) => {
            warn!(sni = %sni, error = ?err, "cannot reuse persisted acme certificate; attempting renewal");
            false
        }
    }
}

async fn ensure_certificate_if_eligible(
    state: &AcmeRuntime,
    account: &Account,
    sni: &str,
    now: impl Fn() -> SystemTime,
) -> Result<()> {
    // Local validation and reuse make no CA request, so they stay available
    // during failure backoff: restoring a valid pair recovers immediately
    // instead of waiting out the CA-side deadline.
    if reuse_local_certificate(state, sni, now()) {
        return Ok(());
    }

    // Each SNI is checked when its turn arrives, and a failed attempt records
    // its deadline when the CA work actually completes. Earlier names in the
    // pass or a slow attempt must not consume the post-failure interval.
    if deferrals(state).failure_active(sni, now()) {
        // Serving validated local material is separate from renewal eligibility:
        // a pair restored during backoff can be installed without a CA order.
        if let Err(err) = load_cert_into_store(state, sni) {
            warn!(sni = %sni, error = ?err, "failed to load restored acme certificate during failure backoff");
        }
        info!(sni = %sni, "acme failure backoff active; skipping certificate order");
        return Ok(());
    }
    match ensure_certificate(state, account, sni).await {
        Ok(()) => {
            deferrals(state).clear_failure(sni);
            Ok(())
        }
        Err(err) => {
            deferrals(state).record_failure(
                sni,
                now(),
                state.failure_backoff_initial,
                state.failure_backoff_max,
            );
            Err(err)
        }
    }
}

async fn ensure_certificate(state: &AcmeRuntime, account: &Account, sni: &str) -> Result<()> {
    let (cert_path, key_path) = cert_paths_for_sni(state, sni);
    info!(sni = %sni, "acme issuing/renewing certificate");
    let identifiers = vec![Identifier::Dns(sni.to_string())];
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .with_context(|| "acme new_order failed")?;

    // Challenge material stays available until the order is ready; the block
    // owns every error path and cleanup runs once when it ends.
    let mut cleanups: Vec<ChallengeCleanup> = Vec::new();
    let status: Result<OrderStatus> = async {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result?;
            if authz.status == instant_acme::AuthorizationStatus::Valid {
                continue;
            }
            let challenge_type = configured_challenge_type(state)?;
            let Some(mut challenge) = authz.challenge(challenge_type) else {
                return Err(anyhow!(
                    "no {} challenge for authorization",
                    configured_challenge_name(state)
                ));
            };
            prepare_challenge(state, &challenge, &mut cleanups).await?;
            challenge
                .set_ready()
                .await
                .with_context(|| "acme challenge set_ready failed")?;
        }
        order
            .poll_ready(&RetryPolicy::default())
            .await
            .with_context(|| "acme order poll_ready failed")
    }
    .await;
    cleanup_challenges(state, cleanups).await;
    let status = status?;
    if status != OrderStatus::Ready {
        return Err(anyhow!("acme order not ready (status={:?})", status));
    }

    let key_pem = order
        .finalize()
        .await
        .with_context(|| "acme finalize failed")?;
    let cert_chain_pem = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .with_context(|| "acme poll_certificate failed")?;

    ensure_dir(cert_path.parent().unwrap_or(&state.certs_dir), 0o700)?;
    // These writes are not a transaction. If interrupted, pair validation prevents publication
    // and the next ensure retries issuance even if the old leaf is not yet due for renewal.
    write_bytes_file(&key_path, key_pem.as_bytes(), 0o600)?;
    write_bytes_file(&cert_path, cert_chain_pem.as_bytes(), 0o644)?;

    if !load_cert_into_store(state, sni)? {
        return Err(anyhow!(
            "ACME certificate/key pair missing after issuance for {sni}"
        ));
    }
    // The new leaf has a new identity, so its CA window must be fetched afresh.
    ari(state).clear(sni);
    if let Err(err) = record_issuance_deferral(state, sni, &cert_path, SystemTime::now()) {
        warn!(sni = %sni, error = ?err, "failed to record post-issuance deferral");
    }
    refresh_ari(state, account, sni, SystemTime::now()).await;
    Ok(())
}

/// Refreshes the CA-directed renewal window for one SNI when its poll
/// deadline is due. A failure never fails renewal: it only backs off the next
/// poll, and the operator's lead schedule keeps deciding until a window is
/// available again.
async fn refresh_ari(state: &AcmeRuntime, account: &Account, sni: &str, now: SystemTime) {
    let (unsupported, poll_due) = {
        let schedules = ari(state);
        (schedules.is_unsupported(), schedules.poll_due(sni, now))
    };
    if unsupported || !poll_due {
        return;
    }
    let (cert_path, _) = cert_paths_for_sni(state, sni);
    let Ok(chain) = load_cert_chain(&cert_path) else {
        ari(state).clear(sni);
        return;
    };
    let (_, not_after) = match leaf_validity(&chain, sni) {
        Ok(validity) => validity,
        Err(err) => {
            warn!(sni = %sni, error = ?err, "cannot read acme certificate validity for renewal information");
            ari(state).clear(sni);
            return;
        }
    };
    // RFC 9773 section 4.3: never poll once the certificate has expired.
    if now >= not_after {
        ari(state).clear(sni);
        return;
    }
    let Some(leaf) = chain.first() else {
        ari(state).clear(sni);
        return;
    };
    let cert_id = match CertificateIdentifier::try_from(leaf) {
        Ok(cert_id) => cert_id,
        Err(err) => {
            warn!(sni = %sni, error = %err, "acme certificate has no renewal information identifier");
            ari(state).record_failure(sni, now);
            return;
        }
    };
    match account.renewal_info(&cert_id).await {
        Ok((info, retry_after)) => {
            let now = SystemTime::now();
            let window = offset_to_system_time(info.suggested_window.start.unix_timestamp_nanos())
                .zip(offset_to_system_time(
                    info.suggested_window.end.unix_timestamp_nanos(),
                ))
                .and_then(|(start, end)| {
                    ari_renewal_time(start, end, not_after, now, &cert_id.to_string())
                });
            match window {
                Some(renew_at) => ari(state).record_window(sni, renew_at, retry_after, now),
                None => {
                    warn!(sni = %sni, "acme renewal information suggested an unusable window");
                    ari(state).record_failure(sni, now);
                }
            }
        }
        Err(instant_acme::Error::Unsupported(_)) => ari(state).record_unsupported(),
        Err(err) => {
            warn!(sni = %sni, error = ?err, "acme renewal information fetch failed");
            ari(state).record_failure(sni, now);
        }
    }
}

enum ChallengeCleanup {
    Http01Token(String),
    Dns01Record { domain: String, value: String },
    TlsAlpn01Cert(String),
}

fn configured_challenge_name(state: &AcmeRuntime) -> &str {
    state.challenge.trim()
}

fn configured_challenge_type(state: &AcmeRuntime) -> Result<ChallengeType> {
    match configured_challenge_name(state) {
        "http-01" => Ok(ChallengeType::Http01),
        "dns-01" => Ok(ChallengeType::Dns01),
        "tls-alpn-01" => Ok(ChallengeType::TlsAlpn01),
        other => Err(anyhow!("unsupported acme.challenge {other}")),
    }
}

async fn prepare_challenge(
    state: &AcmeRuntime,
    challenge: &instant_acme::ChallengeHandle<'_>,
    cleanups: &mut Vec<ChallengeCleanup>,
) -> Result<()> {
    match configured_challenge_name(state) {
        "http-01" => {
            let token = challenge.token.clone();
            let key_auth = challenge.key_authorization().as_str().to_string();
            state.tokens.insert(token.clone(), key_auth);
            cleanups.push(ChallengeCleanup::Http01Token(token));
            Ok(())
        }
        "dns-01" => {
            let hook = state
                .dns_hook
                .as_ref()
                .ok_or_else(|| anyhow!("acme.dns_hook missing for dns-01"))?;
            let domain = challenge.identifier().to_string();
            let value = challenge.key_authorization().dns_value();
            cleanups.push(ChallengeCleanup::Dns01Record {
                domain: domain.clone(),
                value: value.clone(),
            });
            run_dns_hook(
                hook.set_command.as_str(),
                &domain,
                &value,
                Duration::from_secs(hook.timeout_secs),
            )
            .await?;
            if hook.propagation_wait_secs > 0 {
                sleep(Duration::from_secs(hook.propagation_wait_secs)).await;
            }
            Ok(())
        }
        "tls-alpn-01" => {
            let sni = challenge.identifier().to_string().to_ascii_lowercase();
            let key_auth = challenge.key_authorization();
            let cert = tls_alpn01_challenge_cert(&sni, key_auth.digest().as_ref())?;
            state.tls_alpn01.upsert(sni.clone(), Arc::new(cert));
            cleanups.push(ChallengeCleanup::TlsAlpn01Cert(sni));
            Ok(())
        }
        other => Err(anyhow!("unsupported acme.challenge {other}")),
    }
}

async fn cleanup_challenges(state: &AcmeRuntime, cleanups: Vec<ChallengeCleanup>) {
    for cleanup in cleanups {
        match cleanup {
            ChallengeCleanup::Http01Token(token) => {
                state.tokens.remove(&token);
            }
            ChallengeCleanup::Dns01Record { domain, value } => {
                if let Some(hook) = state.dns_hook.as_ref()
                    && let Err(err) = run_dns_hook(
                        hook.clear_command.as_str(),
                        &domain,
                        &value,
                        Duration::from_secs(hook.timeout_secs),
                    )
                    .await
                {
                    warn!(domain = %domain, error = ?err, "acme dns-01 cleanup hook failed");
                }
            }
            ChallengeCleanup::TlsAlpn01Cert(sni) => {
                state.tls_alpn01.remove(&sni);
            }
        }
    }
}

fn tls_alpn01_challenge_cert(sni: &str, digest: &[u8]) -> Result<CertifiedKey> {
    let mut params = CertificateParams::new(vec![sni.to_string()])?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, sni);
    params
        .custom_extensions
        .push(CustomExtension::new_acme_identifier(digest));
    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let signing_key = any_supported_type(&key).map_err(|_| anyhow!("unsupported key"))?;
    Ok(CertifiedKey::new(vec![cert.der().clone()], signing_key))
}

async fn run_dns_hook(command: &str, domain: &str, value: &str, deadline: Duration) -> Result<()> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("acme dns hook command must not be empty"));
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (trimmed, domain, value, deadline);
        Err(anyhow!(
            "acme dns hook commands are not supported on this platform"
        ))
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new("sh");
        // setpgid runs in the child before exec, so even the shell's first
        // descendant belongs to the group supervised below.
        command.arg("-c").arg(trimmed);
        command.process_group(0);
        command
            .env("QPX_ACME_DOMAIN", domain)
            .env("QPX_ACME_TXT_VALUE", value);
        let mut child = command.spawn().context("failed to spawn acme dns hook")?;
        let mut tree = match dns_hook_process::ProcessTree::new(Some(child.id())) {
            Ok(tree) => tree,
            Err(error) => {
                // Construction happens after spawn: reap even without a tree guard.
                let _ = child.kill();
                tokio::task::spawn_blocking(move || child.wait())
                    .await
                    .with_context(|| format!("{error}; failed to reap dns hook child"))?
                    .with_context(|| format!("{error}; failed to reap dns hook child"))?;
                return Err(error);
            }
        };
        // The blocking waiter owns the std child; the JoinHandle survives a
        // timeout so the shell is always reaped. Group kill needs no child
        // handle: terminate() signals the whole process group.
        let mut waiter = tokio::task::spawn_blocking(move || child.wait());
        let outcome = tokio::time::timeout(deadline, &mut waiter).await;
        let error = match outcome {
            Ok(Ok(Ok(status))) => {
                // Normal shell completion preserves detached descendants, as before.
                tree.disarm()?;
                if status.success() {
                    return Ok(());
                }
                anyhow!("acme dns hook command failed with status {status}")
            }
            Ok(Ok(Err(error))) => Err::<std::process::ExitStatus, _>(error)
                .context("failed to wait for acme dns hook")
                .unwrap_err(),
            Ok(Err(error)) => Err::<std::process::ExitStatus, _>(error)
                .context("failed to wait for acme dns hook")
                .unwrap_err(),
            Err(_) => anyhow!("acme dns hook command timed out after {deadline:?}"),
        };
        tree.terminate();
        if !waiter.is_finished() {
            // Timeout: the waiter still owns the child; the group was SIGKILLed
            // above, so awaiting reaps the shell before reporting the timeout.
            // Cancelling this await drops the JoinHandle without aborting the
            // waiter, which then reaps detached; the tree Drop already killed
            // the group.
            let _ = waiter
                .await
                .with_context(|| format!("{error}; failed to reap dns hook child"))?
                .with_context(|| format!("{error}; failed to reap dns hook child"))?;
        }
        Err(error)
    }
    #[cfg(windows)]
    {
        let mut command = {
            let mut command = Command::new("cmd");
            command
                .arg("/C")
                .arg(trimmed)
                .creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED);
            command
        };
        command
            .env("QPX_ACME_DOMAIN", domain)
            .env("QPX_ACME_TXT_VALUE", value)
            .kill_on_drop(true);

        let mut tree = dns_hook_process::ProcessTree::new()?;
        let mut child = command.spawn().context("failed to spawn acme dns hook")?;

        let outcome = tokio::time::timeout(deadline, async {
            tree.assign_and_resume(&child).await?;
            child
                .wait()
                .await
                .context("failed to wait for acme dns hook")
        })
        .await;
        let error = match outcome {
            Ok(Ok(status)) => {
                // Normal shell completion preserves detached descendants, as before.
                tree.disarm()?;
                if status.success() {
                    return Ok(());
                }
                anyhow!("acme dns hook command failed with status {status}")
            }
            Ok(Err(error)) => error,
            Err(_) => anyhow!("acme dns hook command timed out after {deadline:?}"),
        };
        tree.terminate();
        // Always reap explicitly on timeout/setup failure. kill_on_drop remains
        // enabled if this wait itself is cancelled; it supplies Tokio's reaper.
        let _ = child.start_kill();
        child
            .wait()
            .await
            .with_context(|| format!("{error}; failed to reap dns hook child"))?;
        Err(error)
    }
}

#[cfg(unix)]
mod dns_hook_process {
    use anyhow::{Context, Result};

    pub(super) struct ProcessTree(Option<libc::pid_t>);

    impl ProcessTree {
        pub(super) fn new(pid: Option<u32>) -> Result<Self> {
            let pid = pid.context("dns hook process id missing")?;
            let group = libc::pid_t::try_from(pid).context("dns hook process id out of range")?;
            Ok(Self(Some(group)))
        }

        pub(super) fn disarm(&mut self) -> anyhow::Result<()> {
            self.0 = None;
            Ok(())
        }

        pub(super) fn terminate(&mut self) {
            if let Some(group) = self.0.take() {
                // SAFETY: the positive pid identifies the private process group
                // established before exec. A negative pid targets that whole group.
                if unsafe { libc::kill(-group, libc::SIGKILL) } != 0 {
                    let error = std::io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::ESRCH) {
                        tracing::warn!(%error, "failed to kill acme dns hook process group");
                    }
                }
            }
        }
    }

    impl Drop for ProcessTree {
        fn drop(&mut self) {
            self.terminate();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::ProcessTree;

        #[test]
        fn dns_hook_process_tree_rejects_missing_or_out_of_range_pid() {
            for (pid, message) in [
                (None, "dns hook process id missing"),
                (Some(u32::MAX), "dns hook process id out of range"),
            ] {
                let error = ProcessTree::new(pid).err().expect("invalid pid must fail");
                assert_eq!(error.to_string(), message);
            }
        }
    }
}

#[cfg(windows)]
mod dns_hook_process {
    use anyhow::{Context, Result, anyhow};
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

    // OwnedHandle is Send; closing the last job handle kills all assigned
    // processes synchronously even when the supervising future is cancelled.
    pub(super) struct ProcessTree(Option<OwnedHandle>);

    impl ProcessTree {
        pub(super) fn new() -> Result<Self> {
            // SAFETY: null attributes/name create an unnamed, non-inheritable job.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error()).context("create dns hook job");
            }
            // SAFETY: CreateJobObjectW returned a valid handle, now uniquely owned.
            let tree = Self(Some(unsafe { OwnedHandle::from_raw_handle(handle) }));
            tree.set_limits(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)?;
            Ok(tree)
        }

        fn job_handle(&self) -> Result<&OwnedHandle> {
            self.0.as_ref().context("dns hook job handle missing")
        }

        fn set_limits(&self, flags: u32) -> Result<()> {
            let job = self.job_handle()?;
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = flags;
            // SAFETY: the job handle is live and the pointer/size describe the
            // required initialized structure, which remains valid for this call.
            let ok = unsafe {
                SetInformationJobObject(
                    job.as_raw_handle(),
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of_val(&limits) as u32,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error()).context("set dns hook job limits");
            }
            Ok(())
        }

        pub(super) async fn assign_and_resume(&self, child: &tokio::process::Child) -> Result<()> {
            {
                let job = self.job_handle()?;
                let process = child
                    .raw_handle()
                    .context("dns hook process handle missing")?;
                // SAFETY: both handles remain owned and live throughout the call.
                // CREATE_SUSPENDED prevents the shell from running before assignment.
                if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process) } == 0 {
                    return Err(io::Error::last_os_error()).context("assign dns hook job");
                }
            }
            let pid = child.id().context("dns hook process id missing")?;
            // std/Tokio closes the initial thread handle. Enumerate on the shared
            // blocking pool, not the async executor. This task only opens a handle:
            // cancellation cannot cause a later, unsupervised ResumeThread.
            let thread = tokio::task::spawn_blocking(move || suspended_thread(pid))
                .await
                .context("find dns hook primary thread task")??;
            // SAFETY: the handle owns the suspended shell's primary thread. The
            // child/job are still alive, and assignment succeeded before this call.
            let previous = unsafe { ResumeThread(thread.as_raw_handle()) };
            if previous != 1 {
                if previous == u32::MAX {
                    return Err(io::Error::last_os_error()).context("resume dns hook thread");
                }
                return Err(anyhow!(
                    "unexpected dns hook thread suspend count {previous}"
                ));
            }
            Ok(())
        }

        pub(super) fn disarm(&mut self) -> Result<()> {
            // If this fails the guard stays armed: never leak unsupervised work.
            self.set_limits(0)
        }

        pub(super) fn terminate(&mut self) {
            drop(self.0.take());
        }
    }

    fn suspended_thread(pid: u32) -> Result<OwnedHandle> {
        // SAFETY: TH32CS_SNAPTHREAD takes a system-wide snapshot (pid ignored).
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error()).context("snapshot dns hook threads");
        }
        // SAFETY: snapshot is a valid, uniquely owned Toolhelp handle.
        let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
        let mut entry = THREADENTRY32 {
            dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        // SAFETY: snapshot is live and entry has the required initialized size.
        let mut found = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) };
        while found != 0 {
            if entry.th32OwnerProcessID == pid {
                // A CREATE_SUSPENDED process has only its initial thread: no
                // application code has run yet to create any others.
                // SAFETY: OpenThread validates the snapshot's thread id; request
                // only resume access and a non-inheritable handle.
                let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
                if thread.is_null() {
                    return Err(io::Error::last_os_error()).context("open dns hook primary thread");
                }
                // SAFETY: OpenThread returned a valid, uniquely owned handle.
                return Ok(unsafe { OwnedHandle::from_raw_handle(thread) });
            }
            entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            // SAFETY: snapshot and writable, sized entry remain valid.
            found = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) };
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
            return Err(error).context("enumerate dns hook threads");
        }
        Err(anyhow!("dns hook primary thread not found"))
    }

    #[cfg(test)]
    mod tests {
        use super::ProcessTree;

        #[tokio::test]
        async fn dns_hook_process_tree_rejects_missing_job_handle() {
            let tree = ProcessTree(None);
            assert_eq!(
                tree.set_limits(0).unwrap_err().to_string(),
                "dns hook job handle missing"
            );
            let mut child = tokio::process::Command::new("cmd")
                .args(["/C", "exit 0"])
                .kill_on_drop(true)
                .spawn()
                .expect("spawn hook child");
            child.wait().await.expect("reap hook child");
            assert_eq!(
                tree.assign_and_resume(&child)
                    .await
                    .unwrap_err()
                    .to_string(),
                "dns hook job handle missing"
            );
        }
    }
}

fn renewal_point(
    not_before: SystemTime,
    not_after: SystemTime,
    renew_before_days: u64,
) -> Result<SystemTime> {
    let lifetime = not_after
        .duration_since(not_before)
        .map_err(|_| anyhow!("invalid cert validity: not_after precedes not_before"))?;
    let configured = Duration::from_secs(renew_before_days.saturating_mul(86_400));
    // A lead longer than the leaf's lifetime would put the renewal point at or
    // before issuance, so the hourly manager would reissue on every pass.
    // Keep the operator's lead as policy but bound it to the observed span.
    let lead = configured.min(lifetime / 2);
    if lead.is_zero() {
        return Err(anyhow!(
            "certificate lifetime too short to schedule renewal"
        ));
    }
    not_after
        .checked_sub(lead)
        .ok_or_else(|| anyhow!("invalid cert not_after (too early)"))
}

fn should_renew_at(
    not_before: SystemTime,
    not_after: SystemTime,
    renew_before_days: u64,
    ari_renew_at: Option<SystemTime>,
    now: SystemTime,
) -> Result<bool> {
    // A CA-suggested window is authoritative while it still leaves time before
    // expiry; otherwise the operator's lead schedule decides.
    if let Some(renew_at) = ari_renew_at.filter(|renew_at| *renew_at < not_after) {
        return Ok(now >= renew_at);
    }
    Ok(now >= renewal_point(not_before, not_after, renew_before_days)?)
}

/// The instant a suggested window asks for renewal: immediately once the
/// window has started, otherwise a stable point inside it derived from the
/// certificate identity, so a fleet renewing distinct certificates does not
/// wake at one instant. A window that is empty or reaches past expiry adds no
/// information and leaves the operator's lead schedule in charge.
fn ari_renewal_time(
    window_start: SystemTime,
    window_end: SystemTime,
    not_after: SystemTime,
    now: SystemTime,
    identity: &str,
) -> Option<SystemTime> {
    if window_end <= window_start || window_end >= not_after {
        return None;
    }
    if window_start <= now {
        return Some(now);
    }
    let span = window_end.duration_since(window_start).ok()?;
    // FNV-1a is stable across processes and hosts: every instance sharing a
    // certificate picks the same point instead of a fresh random one.
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in identity.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let fraction = hash as f64 / (u64::MAX as f64 + 1.0);
    Some(window_start + span.mul_f64(fraction))
}

/// Converts a certificate timestamp to [`SystemTime`], rejecting instants
/// before the Unix epoch.
fn offset_to_system_time(unix_nanos: i128) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_nanos(u64::try_from(unix_nanos).ok()?))
}

fn read_leaf_validity(cert_path: &Path) -> Result<(SystemTime, SystemTime)> {
    let chain = load_cert_chain(cert_path)?;
    leaf_validity(&chain, &cert_path.display().to_string())
}

fn leaf_validity(
    chain: &[CertificateDer<'static>],
    context: &str,
) -> Result<(SystemTime, SystemTime)> {
    let der = chain
        .first()
        .ok_or_else(|| anyhow!("no certificate found for {context}"))?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|e| anyhow!("invalid x509 for {context}: {e:?}"))?;
    let not_before = cert.validity().not_before.to_datetime().unix_timestamp();
    let not_after = cert.validity().not_after.to_datetime().unix_timestamp();
    if not_before < 0 || not_after < 0 {
        return Err(anyhow!("invalid x509 validity for {context}"));
    }
    Ok((
        UNIX_EPOCH + Duration::from_secs(not_before as u64),
        UNIX_EPOCH + Duration::from_secs(not_after as u64),
    ))
}

fn sanitize_sni(sni: &str) -> String {
    sni.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

pub(crate) fn ensure_dir(path: &Path, mode: u32) -> Result<()> {
    ensure_directory_components(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    Ok(())
}

pub(crate) fn ensure_directory_components(path: &Path) -> Result<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if current.exists() {
            let meta = fs::symlink_metadata(&current)?;
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "refusing to use symlinked ACME path component {}",
                    current.display()
                ));
            }
            if !meta.is_dir() {
                return Err(anyhow!(
                    "ACME path component is not a directory: {}",
                    current.display()
                ));
            }
            reject_untrusted_ancestor(&current, &meta)?;
            continue;
        }
        fs::create_dir(&current)?;
        set_private_directory_permissions(&current)?;
    }
    Ok(())
}

fn set_private_directory_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(unix)]
fn reject_untrusted_ancestor(path: &Path, meta: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let mode = meta.mode();
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let sticky_bit = u32::from(libc::S_ISVTX);
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let sticky_bit = libc::S_ISVTX;
    let sticky = mode & sticky_bit != 0;
    // SAFETY: geteuid has no preconditions and only reads the current process credentials.
    let euid = unsafe { libc::geteuid() };

    if meta.uid() != 0 && meta.uid() != euid {
        return Err(anyhow!(
            "refusing ACME ancestor directory not owned by root or current user: {}",
            path.display()
        ));
    }
    if mode & 0o002 != 0 && !sticky {
        return Err(anyhow!(
            "refusing attacker-writable ACME ancestor directory {}",
            path.display()
        ));
    }
    if !sticky && mode & 0o020 != 0 && meta.uid() != euid {
        return Err(anyhow!(
            "refusing group-writable ACME ancestor directory not owned by current user: {}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn reject_untrusted_ancestor(_path: &Path, _meta: &fs::Metadata) -> Result<()> {
    Ok(())
}

fn write_bytes_file(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;

    let mut file = qpx_core::secure_file::open_secure_output_file(path)
        .map_err(|err| anyhow!("failed to open ACME material {}: {err}", path.display()))?;
    file.write_all(contents)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::ConfigProvider;
    #[cfg(unix)]
    use crate::store::{AcmeCertStore, Http01TokenStore, TlsAlpn01CertStore};
    #[cfg(unix)]
    #[cfg(unix)]
    use std::sync::Mutex;
    #[cfg(unix)]
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(unix)]
    const TEST_SNI: &str = "acme.example";

    #[cfg(unix)]
    const FAILURE_BACKOFF_INITIAL: Duration =
        Duration::from_secs(AcmeConfig::DEFAULT_FAILURE_BACKOFF_INITIAL_SECS);
    #[cfg(unix)]
    const FAILURE_BACKOFF_MAX: Duration =
        Duration::from_secs(AcmeConfig::DEFAULT_FAILURE_BACKOFF_MAX_SECS);

    #[cfg(unix)]
    struct UnusedConfigProvider;

    #[cfg(unix)]
    impl ConfigProvider for UnusedConfigProvider {
        fn current_operational_config(&self) -> Arc<Config> {
            panic!("certificate loading does not consult operational configuration")
        }
    }

    #[cfg(unix)]
    fn pair_for_sni(sni: &str) -> (rcgen::Certificate, KeyPair) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![sni.to_string()]).unwrap();
        params.not_after = rcgen::date_time_ymd(4096, 1, 1);
        (params.self_signed(&key).unwrap(), key)
    }

    #[cfg(unix)]
    fn write_pair_for_sni(
        state: &AcmeRuntime,
        sni: &str,
        cert: &rcgen::Certificate,
        key: &KeyPair,
    ) {
        let (cert_path, key_path) = cert_paths_for_sni(state, sni);
        ensure_dir(cert_path.parent().unwrap(), 0o700).unwrap();
        write_bytes_file(&key_path, key.serialize_pem().as_bytes(), 0o600).unwrap();
        write_bytes_file(&cert_path, cert.pem().as_bytes(), 0o644).unwrap();
    }

    #[cfg(unix)]
    struct CertFixture(AcmeRuntime);

    #[cfg(unix)]
    impl CertFixture {
        fn new() -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            // Canonicalize so macOS /var (/private/var symlink) does not trip ensure_dir.
            let base = std::fs::canonicalize(std::env::temp_dir())
                .expect("canonicalize system temp directory");
            let dir = base.join(format!(
                "qpx-acme-pair-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ));
            ensure_dir(&dir, 0o700).unwrap();
            Self(AcmeRuntime {
                operational_config_provider: Arc::new(UnusedConfigProvider),
                directory_url: String::new(),
                challenge: "http-01".to_string(),
                renew_before_days: 30,
                contact_email: None,
                tos_agreed: true,
                http01_listen: None,
                dns_hook: None,
                account_path: dir.join("account.json"),
                certs_dir: dir,
                failure_backoff_initial: FAILURE_BACKOFF_INITIAL,
                failure_backoff_max: FAILURE_BACKOFF_MAX,
                store: Arc::new(AcmeCertStore::new()),
                #[cfg(feature = "http3")]
                quic_store: Arc::new(crate::AcmeQuicCertStore::new()),
                tokens: Arc::new(Http01TokenStore::new()),
                tls_alpn01: Arc::new(TlsAlpn01CertStore::new()),
                deferrals: Mutex::new(Deferrals::default()),
                ari: Mutex::new(AriSchedules::default()),
            })
        }

        fn write_pair(&self, cert: &rcgen::Certificate, key: &KeyPair) {
            write_pair_for_sni(&self.0, TEST_SNI, cert, key);
        }

        fn assert_empty(&self) {
            assert!(self.0.store.get(TEST_SNI).is_none());
            #[cfg(feature = "http3")]
            assert!(self.0.quic_store.get(TEST_SNI).is_none());
        }
    }

    #[cfg(unix)]
    impl Drop for CertFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0.certs_dir);
        }
    }

    #[cfg(unix)]
    fn test_pair() -> (rcgen::Certificate, KeyPair) {
        pair_for_sni(TEST_SNI)
    }

    #[cfg(unix)]
    fn unix_days_to_ymd(unix_secs: u64) -> (i32, u8, u8) {
        // Days since 1970-01-01 to a UTC calendar date (civil_from_days).
        let days = (unix_secs / 86_400) as i64;
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let month = mp + if mp < 10 { 3 } else { -9 };
        (
            (yoe + era * 400 + i64::from(month <= 2)) as i32,
            month as u8,
            (doy - (153 * mp + 2) / 5 + 1) as u8,
        )
    }

    #[cfg(unix)]
    fn pair_valid_from_to(
        sni: &str,
        not_before: SystemTime,
        not_after: SystemTime,
    ) -> (rcgen::Certificate, KeyPair) {
        let to_secs = |time: SystemTime| time.duration_since(UNIX_EPOCH).unwrap().as_secs();
        let (year, month, day) = unix_days_to_ymd(to_secs(not_before));
        let (end_year, end_month, end_day) = unix_days_to_ymd(to_secs(not_after));
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![sni.to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(year, month, day);
        params.not_after = rcgen::date_time_ymd(end_year, end_month, end_day);
        (params.self_signed(&key).unwrap(), key)
    }

    #[cfg(unix)]
    fn backdated_due_pair() -> (rcgen::Certificate, KeyPair) {
        backdated_due_pair_for_sni(TEST_SNI)
    }

    #[cfg(unix)]
    fn backdated_due_pair_for_sni(sni: &str) -> (rcgen::Certificate, KeyPair) {
        // Six-day leaf backdated four days: still valid, but due under the default
        // 30-day lead because the lead is clamped to half of its lifetime.
        let today = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / 86_400
            * 86_400;
        let issued = UNIX_EPOCH + Duration::from_secs(today - 4 * 86_400);
        pair_valid_from_to(sni, issued, issued + Duration::from_secs(6 * 86_400))
    }

    #[cfg(unix)]
    fn failure_entry(fixture: &CertFixture, sni: &str) -> Option<(SystemTime, u32)> {
        fixture
            .0
            .deferrals
            .lock()
            .unwrap()
            .failure
            .get(&sni.to_ascii_lowercase())
            .copied()
    }

    #[cfg(unix)]
    fn reuse_existing_certificate(state: &AcmeRuntime, sni: &str) -> Result<bool> {
        Ok(reuse_decision_at(state, sni, SystemTime::now())? == ReuseDecision::Reusable)
    }

    fn should_renew(
        not_before: SystemTime,
        not_after: SystemTime,
        renew_before_days: u64,
    ) -> Result<bool> {
        should_renew_at(
            not_before,
            not_after,
            renew_before_days,
            None,
            SystemTime::now(),
        )
    }

    #[cfg(unix)]
    fn record_failure(state: &AcmeRuntime, sni: &str, now: SystemTime) {
        deferrals(state).record_failure(
            sni,
            now,
            state.failure_backoff_initial,
            state.failure_backoff_max,
        );
    }

    #[cfg(unix)]
    fn deferral_until(fixture: &CertFixture) -> Option<SystemTime> {
        fixture
            .0
            .deferrals
            .lock()
            .unwrap()
            .issuance
            .get(TEST_SNI)
            .copied()
    }

    #[cfg(unix)]
    #[derive(Clone)]
    struct IssuedCert {
        der: Vec<u8>,
        pem: String,
    }

    #[cfg(unix)]
    struct FakeAcmeCa {
        directory_url: String,
        root: PathBuf,
        new_orders: Arc<AtomicU64>,
        issued_cert: Arc<Mutex<Option<IssuedCert>>>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    #[cfg(unix)]
    fn decode_base64url(input: &str) -> Option<Vec<u8>> {
        let mut accumulator = 0u32;
        let mut bits = 0u32;
        let mut decoded = Vec::new();
        for byte in input.bytes() {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return None,
            };
            accumulator = (accumulator << 6) | u32::from(value);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                decoded.push((accumulator >> bits) as u8);
            }
        }
        Some(decoded)
    }

    #[cfg(unix)]
    fn jws_payload(body: &[u8]) -> Option<Vec<u8>> {
        let envelope: serde_json::Value = serde_json::from_slice(body).ok()?;
        decode_base64url(envelope.get("payload")?.as_str()?)
    }

    #[cfg(unix)]
    fn acme_dns_identifier(payload: &[u8]) -> Option<String> {
        let request: serde_json::Value = serde_json::from_slice(payload).ok()?;
        request
            .get("identifiers")?
            .get(0)?
            .get("value")?
            .as_str()
            .map(str::to_string)
    }

    #[cfg(unix)]
    impl FakeAcmeCa {
        fn start(certs_dir: &Path) -> Self {
            Self::start_with_success(certs_dir, None)
        }

        fn start_issuing_for(certs_dir: &Path, sni: &str) -> Self {
            Self::start_with_success(certs_dir, Some(sni))
        }

        fn start_with_success(certs_dir: &Path, success_sni: Option<&str>) -> Self {
            use rcgen::{
                BasicConstraints, CertificateSigningRequestParams, ExtendedKeyUsagePurpose, IsCa,
                KeyUsagePurpose,
            };
            use rustls::ServerConfig;
            use rustls::pki_types::CertificateSigningRequestDer;
            use rustls::server::ServerConnection;
            use std::io::{Read, Write};
            use std::net::TcpListener;

            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::new(vec![]).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let root = certs_dir.join("root.pem");
            fs::write(&root, ca_cert.pem()).unwrap();
            let ca_cert_pem = ca_cert.pem();
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
            params.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
            ];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let cert = params
                .signed_by(&key, &rcgen::Issuer::from_params(&ca_params, &ca_key))
                .unwrap();
            let tls = Arc::new(
                ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone(), ca_cert.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )
                .unwrap(),
            );
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let base = format!("https://{}", listener.local_addr().unwrap());
            let directory_url = format!("{base}/dir");
            let new_orders = Arc::new(AtomicU64::new(0));
            let server_orders = Arc::clone(&new_orders);
            let stop = Arc::new(AtomicBool::new(false));
            let server_stop = Arc::clone(&stop);
            let success_sni = success_sni.map(str::to_string);
            let challenge_ready = Arc::new(AtomicBool::new(false));
            let server_challenge_ready = Arc::clone(&challenge_ready);
            let finalized = Arc::new(AtomicBool::new(false));
            let server_finalized = Arc::clone(&finalized);
            let issued_cert = Arc::new(Mutex::new(None));
            let server_issued_cert = Arc::clone(&issued_cert);
            let thread = std::thread::spawn(move || {
                let mut nonce = 0u64;
                while !server_stop.load(Ordering::Relaxed) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    // Accepted sockets inherit O_NONBLOCK on some platforms (macOS/BSD);
                    // the TLS exchange below expects blocking reads and writes.
                    stream.set_nonblocking(false).unwrap();
                    let Ok(mut conn) = ServerConnection::new(tls.clone()) else {
                        continue;
                    };
                    let mut request = Vec::new();
                    let mut body_start = None;
                    let mut content_length = 0usize;
                    loop {
                        if conn.read_tls(&mut stream).unwrap_or(0) == 0 {
                            break;
                        }
                        if conn.process_new_packets().is_err() {
                            break;
                        }
                        while conn.wants_write() {
                            conn.write_tls(&mut stream).unwrap();
                        }
                        let mut buf = [0u8; 4096];
                        loop {
                            match conn.reader().read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => request.extend_from_slice(&buf[..n]),
                            }
                        }
                        if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            body_start = Some(pos + 4);
                            let head = String::from_utf8_lossy(&request[..pos]);
                            content_length = head
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse().ok())?
                                })
                                .unwrap_or(0);
                            if request.len() >= pos + 4 + content_length {
                                break;
                            }
                        }
                    }
                    let Some(body_start) = body_start else {
                        continue;
                    };
                    let body_end = body_start + content_length.min(request.len() - body_start);
                    let body = &request[body_start..body_end];
                    let head = String::from_utf8_lossy(&request[..body_start]);
                    let request_line = head.lines().next().unwrap_or("");
                    let (method, target) = request_line.split_once(' ').unwrap_or(("", ""));
                    let path = target.split_whitespace().next().unwrap_or("");
                    nonce += 1;
                    if method == "POST" && path == "/new-order" {
                        server_orders.fetch_add(1, Ordering::SeqCst);
                    }
                    let (status, body, location) = match (method, path) {
                        ("GET", "/dir") => (
                            "200 OK",
                            format!(
                                r#"{{"newNonce":"{base}/nonce","newAccount":"{base}/account","newOrder":"{base}/new-order"}}"#
                            ),
                            None,
                        ),
                        ("HEAD", "/nonce") => ("200 OK", String::new(), None),
                        ("POST", "/account") => {
                            ("201 Created", String::new(), Some(format!("{base}/acct")))
                        }
                        ("POST", "/new-order") => {
                            let requested =
                                jws_payload(body).as_deref().and_then(acme_dns_identifier);
                            if success_sni.is_some()
                                && success_sni.as_deref() == requested.as_deref()
                            {
                                (
                                    "201 Created",
                                    format!(
                                        r#"{{"status":"pending","authorizations":["{base}/auth/ok"],"finalize":"{base}/finalize/ok","error":null}}"#
                                    ),
                                    Some(format!("{base}/order/ok")),
                                )
                            } else {
                                (
                                    "201 Created",
                                    format!(
                                        r#"{{"status":"pending","authorizations":["{base}/auth/1","{base}/auth/2"],"finalize":"{base}/finalize","error":null}}"#
                                    ),
                                    Some(format!("{base}/order")),
                                )
                            }
                        }
                        ("POST", "/auth/1") => (
                            "200 OK",
                            format!(
                                r#"{{"identifier":{{"type":"dns","value":"{TEST_SNI}"}},"status":"pending","challenges":[{{"type":"http-01","url":"{base}/challenge/1","token":"MDEyMzQ1Njc4OWFiY2RlZg","status":"pending","error":null}}]}}"#
                            ),
                            Some(format!("{base}/auth/1")),
                        ),
                        ("POST", "/challenge/1") => (
                            "200 OK",
                            format!(
                                r#"{{"type":"http-01","url":"{base}/challenge/1","token":"MDEyMzQ1Njc4OWFiY2RlZg","status":"processing","error":null}}"#
                            ),
                            Some(format!("{base}/challenge/1")),
                        ),
                        ("POST", "/auth/2") => (
                            "200 OK",
                            format!(
                                r#"{{"identifier":{{"type":"dns","value":"{TEST_SNI}"}},"status":"pending","challenges":[{{"type":"dns-01","url":"{base}/challenge/2","token":"MDEyMzQ1Njc4OWFiY2RlZg","status":"pending","error":null}}]}}"#
                            ),
                            Some(format!("{base}/auth/2")),
                        ),
                        ("POST", "/auth/ok") => (
                            "200 OK",
                            format!(
                                r#"{{"identifier":{{"type":"dns","value":"{}"}},"status":"pending","challenges":[{{"type":"http-01","url":"{base}/challenge/ok","token":"SEALTHEALTHYTOKEN","status":"pending","error":null}}]}}"#,
                                success_sni.as_deref().unwrap_or_default()
                            ),
                            Some(format!("{base}/auth/ok")),
                        ),
                        ("POST", "/challenge/ok") => {
                            server_challenge_ready.store(true, Ordering::SeqCst);
                            (
                                "200 OK",
                                format!(
                                    r#"{{"type":"http-01","url":"{base}/challenge/ok","token":"SEALTHEALTHYTOKEN","status":"processing","error":null}}"#
                                ),
                                Some(format!("{base}/challenge/ok")),
                            )
                        }
                        ("POST", "/order/ok") => {
                            let status = if !server_challenge_ready.load(Ordering::SeqCst) {
                                "pending"
                            } else if server_finalized.load(Ordering::SeqCst) {
                                "valid"
                            } else {
                                "ready"
                            };
                            let certificate = if server_finalized.load(Ordering::SeqCst) {
                                format!(r#""certificate":"{base}/cert/ok","#)
                            } else {
                                String::new()
                            };
                            (
                                "200 OK",
                                format!(
                                    r#"{{"status":"{status}","authorizations":[],"finalize":"{base}/finalize/ok",{certificate}"error":null}}"#
                                ),
                                Some(format!("{base}/order/ok")),
                            )
                        }
                        ("POST", "/finalize/ok") => {
                            // instant-acme generates the private key in `finalize()`; issue a
                            // certificate for that CSR so the key qpx writes actually matches.
                            let csr_der = jws_payload(body)
                                .and_then(|payload| {
                                    let request: serde_json::Value =
                                        serde_json::from_slice(&payload).ok()?;
                                    decode_base64url(request.get("csr")?.as_str()?)
                                })
                                .expect("finalize request must contain a CSR");
                            let csr = CertificateSigningRequestParams::from_der(
                                &CertificateSigningRequestDer::from(csr_der),
                            )
                            .expect("fake CA cannot parse CSR");
                            let mut issued_params = csr.params;
                            let sni = success_sni
                                .as_deref()
                                .expect("issuing CA must know the SNI");
                            issued_params.subject_alt_names =
                                CertificateParams::new(vec![sni.to_string()])
                                    .unwrap()
                                    .subject_alt_names;
                            let issued = issued_params
                                .signed_by(
                                    &csr.public_key,
                                    &rcgen::Issuer::from_params(&ca_params, &ca_key),
                                )
                                .expect("fake CA cannot issue certificate");
                            *server_issued_cert.lock().unwrap() = Some(IssuedCert {
                                der: issued.der().to_vec(),
                                pem: format!("{}{}", issued.pem(), ca_cert_pem),
                            });
                            server_finalized.store(true, Ordering::SeqCst);
                            (
                                "200 OK",
                                format!(
                                    r#"{{"status":"processing","authorizations":[],"finalize":"{base}/finalize/ok","certificate":"{base}/cert/ok","error":null}}"#
                                ),
                                Some(format!("{base}/finalize/ok")),
                            )
                        }
                        ("POST", "/cert/ok") => (
                            "200 OK",
                            server_issued_cert
                                .lock()
                                .unwrap()
                                .clone()
                                .expect("certificate requested before finalize")
                                .pem,
                            None,
                        ),
                        _ => ("404 Not Found", String::new(), None),
                    };
                    let location = location
                        .map(|v| format!("Location: {v}\r\n"))
                        .unwrap_or_default();
                    let response = format!(
                        "HTTP/1.1 {status}\r\nReplay-Nonce: n{nonce}\r\nContent-Length: {}\r\nConnection: close\r\n{location}\r\n{body}",
                        body.len()
                    );
                    conn.writer().write_all(response.as_bytes()).unwrap();
                    conn.send_close_notify();
                    while conn.wants_write() {
                        conn.write_tls(&mut stream).unwrap();
                    }
                }
            });
            Self {
                directory_url,
                root,
                new_orders,
                issued_cert,
                stop,
                thread: Some(thread),
            }
        }

        fn issued_cert(&self) -> IssuedCert {
            self.issued_cert
                .lock()
                .unwrap()
                .clone()
                .expect("fake CA did not issue a certificate")
        }

        async fn account(&self) -> Account {
            Account::builder_with_root(&self.root)
                .unwrap()
                .create(
                    &NewAccount {
                        contact: &[],
                        terms_of_service_agreed: true,
                        only_return_existing: false,
                    },
                    self.directory_url.clone(),
                    None,
                )
                .await
                .unwrap()
                .0
        }

        fn new_order_count(&self) -> u64 {
            self.new_orders.load(Ordering::SeqCst)
        }
    }

    #[cfg(unix)]
    impl Drop for FakeAcmeCa {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(thread) = self.thread.take() {
                thread.join().unwrap();
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn missing_http01_challenge_leaks_provisioned_token() {
        qpx_core::tls::init_rustls_crypto_provider().unwrap();
        let mut fixture = CertFixture::new();
        let ca = FakeAcmeCa::start(&fixture.0.certs_dir);
        fixture.0.directory_url = ca.directory_url.clone();
        fixture.0.challenge = "http-01".to_string();
        let account = ca.account().await;

        let err = ensure_certificate(&fixture.0, &account, TEST_SNI)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("no http-01 challenge for authorization"),
            "unexpected error: {err:#}"
        );
        assert!(
            fixture.0.tokens.get("MDEyMzQ1Njc4OWFiY2RlZg").is_none(),
            "http-01 token was not cleaned up after the missing-challenge error"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failure_deferral_suppresses_new_orders_until_eligible() {
        qpx_core::tls::init_rustls_crypto_provider().unwrap();
        let mut fixture = CertFixture::new();
        let healthy = "healthy.example";
        let ca = FakeAcmeCa::start_issuing_for(&fixture.0.certs_dir, healthy);
        fixture.0.directory_url = ca.directory_url.clone();
        let account = ca.account().await;
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        let err = ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || now)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("no http-01 challenge for authorization"),
            "unexpected error: {err:#}"
        );
        assert_eq!(ca.new_order_count(), 1);
        assert_eq!(
            failure_entry(&fixture, TEST_SNI),
            Some((now + FAILURE_BACKOFF_INITIAL, 1))
        );

        // Still deferred: the pass returns without touching the CA.
        ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || {
            now + Duration::from_secs(60)
        })
        .await
        .unwrap();
        assert_eq!(ca.new_order_count(), 1);

        // A different SNI opens its own order. The fake CA issues a certificate
        // for that order's CSR, so this completes a real issuance and installation.
        ensure_certificate_if_eligible(&fixture.0, &account, healthy, || now)
            .await
            .unwrap();
        assert_eq!(ca.new_order_count(), 2);
        assert_eq!(failure_entry(&fixture, healthy), None);
        assert_eq!(failure_entry(&fixture, TEST_SNI).unwrap().1, 1);
        assert!(fixture.0.store.get(TEST_SNI).is_none());
        #[cfg(feature = "http3")]
        assert!(fixture.0.quic_store.get(TEST_SNI).is_none());

        let issued = ca.issued_cert();
        let loaded = fixture
            .0
            .store
            .get(healthy)
            .expect("issued certificate was not installed");
        assert_eq!(
            loaded.cert.len(),
            2,
            "expected the leaf and the CA certificate"
        );
        assert_eq!(loaded.cert[0].as_ref(), issued.der);
        loaded.keys_match().unwrap();
        #[cfg(feature = "http3")]
        {
            let loaded = fixture.0.quic_store.get(healthy).unwrap();
            assert_eq!(loaded.cert[0].as_ref(), issued.der);
            loaded.keys_match().unwrap();
        }
        let (_, cert) = x509_parser::parse_x509_certificate(&issued.der).unwrap();
        let san = cert.subject_alternative_name().unwrap().unwrap();
        assert!(
            san.value.general_names.iter().any(|name| matches!(
                name,
                x509_parser::extensions::GeneralName::DNSName("healthy.example")
            )),
            "issued certificate has no SAN for {healthy}"
        );

        // Reuse of the freshly issued pair needs no order; the failing name stays
        // deferred during that same interval.
        ensure_certificate_if_eligible(&fixture.0, &account, healthy, || now)
            .await
            .unwrap();
        ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || {
            now + Duration::from_secs(120)
        })
        .await
        .unwrap();
        assert_eq!(ca.new_order_count(), 2);
        assert_eq!(failure_entry(&fixture, TEST_SNI).unwrap().1, 1);

        // Once the first deadline passes, the same SNI retries with a doubled backoff.
        let retry_at = now + FAILURE_BACKOFF_INITIAL + Duration::from_secs(1);
        ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || retry_at)
            .await
            .unwrap_err();
        assert_eq!(ca.new_order_count(), 3);
        assert_eq!(
            failure_entry(&fixture, TEST_SNI),
            Some((retry_at + 2 * FAILURE_BACKOFF_INITIAL, 2))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restored_due_pair_is_served_during_failure_backoff() {
        qpx_core::tls::init_rustls_crypto_provider().unwrap();
        let mut fixture = CertFixture::new();
        let ca = FakeAcmeCa::start(&fixture.0.certs_dir);
        fixture.0.directory_url = ca.directory_url.clone();
        let account = ca.account().await;
        let now = SystemTime::now();

        let err = ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || now)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("no http-01 challenge for authorization"),
            "unexpected error: {err:#}"
        );
        let entry = (now + FAILURE_BACKOFF_INITIAL, 1);
        assert_eq!(failure_entry(&fixture, TEST_SNI), Some(entry));
        assert_eq!(ca.new_order_count(), 1);
        fixture.assert_empty();

        // The restored pair is still valid but already due under the configured
        // lead, so ordinary reuse declines it; only the validating loader serves it.
        let (cert, key) = backdated_due_pair();
        fixture.write_pair(&cert, &key);
        assert!(matches!(
            reuse_decision_at(&fixture.0, TEST_SNI, now).unwrap(),
            ReuseDecision::Due
        ));
        fixture.assert_empty();

        ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || {
            now + Duration::from_secs(60)
        })
        .await
        .unwrap();

        let loaded = fixture
            .0
            .store
            .get(TEST_SNI)
            .expect("restored pair was not installed");
        assert_eq!(loaded.cert, vec![cert.der().clone()]);
        loaded.keys_match().unwrap();
        #[cfg(feature = "http3")]
        {
            let loaded = fixture.0.quic_store.get(TEST_SNI).unwrap();
            assert_eq!(loaded.cert, vec![cert.der().clone()]);
            loaded.keys_match().unwrap();
        }
        assert_eq!(failure_entry(&fixture, TEST_SNI), Some(entry));
        assert_eq!(ca.new_order_count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn matching_not_due_pair_is_loaded_and_reused() {
        let fixture = CertFixture::new();
        let (cert, key) = test_pair();
        fixture.write_pair(&cert, &key);
        assert!(reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());
        let loaded = fixture.0.store.get(TEST_SNI).unwrap();
        assert_eq!(loaded.cert, vec![cert.der().clone()]);
        loaded.keys_match().unwrap();
        #[cfg(feature = "http3")]
        {
            let loaded = fixture.0.quic_store.get(TEST_SNI).unwrap();
            assert_eq!(loaded.cert, vec![cert.der().clone()]);
            loaded.keys_match().unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let (cert_path, key_path) = cert_paths_for_sni(&fixture.0, TEST_SNI);
            assert_eq!(
                fs::metadata(cert_path).unwrap().permissions().mode() & 0o777,
                0o644
            );
            assert_eq!(
                fs::metadata(key_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn key_only_replacement_is_rejected_and_requests_renewal_without_publication() {
        let fixture = CertFixture::new();
        let (cert, key) = test_pair();
        fixture.write_pair(&cert, &key);
        let (cert_path, key_path) = cert_paths_for_sni(&fixture.0, TEST_SNI);
        let (not_before, not_after) = read_leaf_validity(&cert_path).unwrap();
        assert!(!should_renew(not_before, not_after, 30).unwrap());
        let (replacement_cert, replacement_key) = test_pair();
        // Simulate interruption after key.pem is replaced but before cert.pem is written.
        write_bytes_file(&key_path, replacement_key.serialize_pem().as_bytes(), 0o600).unwrap();
        let err = load_cert_into_store(&fixture.0, TEST_SNI).unwrap_err();
        assert!(format!("{err:#}").contains("certificate/key pair"));
        fixture.assert_empty();
        // This is the decision used by ensure: only Ok(true) avoids renewal.
        assert!(reuse_existing_certificate(&fixture.0, TEST_SNI).is_err());
        fixture.assert_empty();

        // Completing/retrying issuance repairs the persisted pair and permits reuse.
        fixture.write_pair(&replacement_cert, &replacement_key);
        assert!(reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());
        assert_eq!(
            fixture.0.store.get(TEST_SNI).unwrap().cert,
            vec![replacement_cert.der().clone()]
        );
    }

    #[cfg(unix)]
    #[test]
    fn invalid_persisted_material_preserves_last_known_good_stores() {
        let fixture = CertFixture::new();
        let (cert, key) = test_pair();
        fixture.write_pair(&cert, &key);
        assert!(load_cert_into_store(&fixture.0, TEST_SNI).unwrap());
        let good = fixture.0.store.get(TEST_SNI).unwrap();
        #[cfg(feature = "http3")]
        let quic_good = fixture.0.quic_store.get(TEST_SNI).unwrap();
        let (_, key_path) = cert_paths_for_sni(&fixture.0, TEST_SNI);
        let assert_rejected = || {
            assert!(!matches!(
                load_cert_into_store(&fixture.0, TEST_SNI),
                Ok(true)
            ));
            assert!(!matches!(
                reuse_existing_certificate(&fixture.0, TEST_SNI),
                Ok(true)
            ));
            assert!(Arc::ptr_eq(&good, &fixture.0.store.get(TEST_SNI).unwrap()));
            #[cfg(feature = "http3")]
            assert!(Arc::ptr_eq(
                &quic_good,
                &fixture.0.quic_store.get(TEST_SNI).unwrap()
            ));
        };
        let replacement_key = KeyPair::generate().unwrap();
        for contents in [
            Some(replacement_key.serialize_pem()),
            Some("invalid key".to_string()),
            None,
        ] {
            match contents {
                Some(contents) => write_bytes_file(&key_path, contents.as_bytes(), 0o600).unwrap(),
                None => fs::remove_file(&key_path).unwrap(),
            }
            assert_rejected();
        }
        // A directory causes a deterministic read failure even when tests run as root.
        fs::create_dir(&key_path).unwrap();
        assert_rejected();
    }

    #[cfg(unix)]
    #[test]
    fn future_dated_certificate_is_neither_reused_nor_loaded() {
        let fixture = CertFixture::new();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2099, 1, 1);
        params.not_after = rcgen::date_time_ymd(2100, 1, 1);
        fixture.write_pair(&params.self_signed(&key).unwrap(), &key);
        let checks: [fn(&AcmeRuntime, &str) -> Result<bool>; 2] =
            [load_cert_into_store, reuse_existing_certificate];
        for check in checks {
            assert!(!matches!(check(&fixture.0, TEST_SNI), Ok(true)));
            fixture.assert_empty();
        }
    }

    #[cfg(unix)]
    #[test]
    fn installed_chain_controls_certificate_validity() {
        let fixture = CertFixture::new();
        let key = KeyPair::generate().unwrap();
        let mut valid_params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
        valid_params.not_after = rcgen::date_time_ymd(2100, 1, 1);
        fixture.write_pair(&valid_params.self_signed(&key).unwrap(), &key);

        let mut future_params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
        future_params.not_before = rcgen::date_time_ymd(2099, 1, 1);
        future_params.not_after = rcgen::date_time_ymd(2100, 1, 1);
        let future = future_params.self_signed(&key).unwrap();
        let chain = vec![CertificateDer::from(future.der().to_vec())];

        assert!(!matches!(
            load_cert_into_store_from_chain(&fixture.0, TEST_SNI, chain),
            Ok(true)
        ));
        fixture.assert_empty();
    }

    #[cfg(unix)]
    #[test]
    fn expired_or_missing_certificate_is_neither_reused_nor_loaded() {
        let fixture = CertFixture::new();
        assert!(!reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2000, 1, 1);
        fixture.write_pair(&params.self_signed(&key).unwrap(), &key);
        let checks: [fn(&AcmeRuntime, &str) -> Result<bool>; 2] =
            [load_cert_into_store, reuse_existing_certificate];
        for check in checks {
            assert!(!matches!(check(&fixture.0, TEST_SNI), Ok(true)));
            fixture.assert_empty();
        }
    }

    #[cfg(unix)]
    #[test]
    fn certificate_due_for_renewal_is_still_loaded_into_store() {
        let mut fixture = CertFixture::new();
        fixture.0.renew_before_days = 40_000;
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        fixture.write_pair(&params.self_signed(&key).unwrap(), &key);
        let (not_before, not_after) =
            read_leaf_validity(&cert_paths_for_sni(&fixture.0, TEST_SNI).0).unwrap();
        assert!(should_renew(not_before, not_after, fixture.0.renew_before_days).unwrap());
        assert!(load_cert_into_store(&fixture.0, TEST_SNI).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn issuance_deferral_is_bounded_and_recorded_only_for_due_leaves() {
        let fixture = CertFixture::new();
        let (cert, key) = backdated_due_pair();
        fixture.write_pair(&cert, &key);
        let (cert_path, _) = cert_paths_for_sni(&fixture.0, TEST_SNI);
        let (not_before, not_after) = read_leaf_validity(&cert_path).unwrap();
        let receipt = SystemTime::now();
        assert!(not_before <= receipt && receipt < not_after);
        assert!(should_renew_at(not_before, not_after, 30, None, receipt).unwrap());
        assert!(!reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());

        record_issuance_deferral(&fixture.0, TEST_SNI, &cert_path, receipt).unwrap();
        // Production clamps the post-issuance deferral before the expiry
        // margin; the fixture's backdated leaf makes that clamp depend on the
        // wall-clock time of day unless the expectation applies it too.
        let expected_deadline =
            (receipt + POST_ISSUANCE_DEFERRAL).min(not_after - POST_ISSUANCE_EXPIRY_MARGIN);
        let deadline = deferral_until(&fixture).expect("deferral recorded after issuance");
        assert_eq!(deadline, expected_deadline);
        assert!(deadline < not_after, "leaf must still be valid at deadline");

        // The bounded deferral suppresses renewal of a usable due pair...
        for at in [receipt, receipt + Duration::from_secs(3600)] {
            assert!(reuse_or_deferred_certificate(&fixture.0, TEST_SNI, at).unwrap());
            assert_eq!(
                fixture.0.store.get(TEST_SNI).unwrap().cert,
                vec![cert.der().clone()]
            );
        }
        // ...but ordinary reuse still declines: the skip comes from the deferral.
        assert!(!reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());

        // At the deadline the deferral is gone: renewal proceeds and the entry is dropped.
        assert!(!reuse_or_deferred_certificate(&fixture.0, TEST_SNI, deadline).unwrap());
        assert!(!deferrals(&fixture.0).issuance_active(TEST_SNI, deadline));
        assert_eq!(deferral_until(&fixture), None);

        // A non-due leaf records no deferral and stays reusable.
        let fixture = CertFixture::new();
        let (cert, key) = test_pair();
        fixture.write_pair(&cert, &key);
        let (cert_path, _) = cert_paths_for_sni(&fixture.0, TEST_SNI);
        let receipt = SystemTime::now();
        record_issuance_deferral(&fixture.0, TEST_SNI, &cert_path, receipt).unwrap();
        assert_eq!(deferral_until(&fixture), None);
        assert!(reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());
        assert!(
            reuse_or_deferred_certificate(&fixture.0, TEST_SNI, receipt + POST_ISSUANCE_DEFERRAL)
                .unwrap()
        );
        assert_eq!(
            fixture.0.store.get(TEST_SNI).unwrap().cert,
            vec![cert.der().clone()]
        );
    }

    #[cfg(unix)]
    #[test]
    fn unusable_due_pairs_are_not_suppressed_by_an_active_deferral() {
        let fixture = CertFixture::new();
        let (cert, key) = backdated_due_pair();
        fixture.write_pair(&cert, &key);
        let (cert_path, key_path) = cert_paths_for_sni(&fixture.0, TEST_SNI);
        let receipt = SystemTime::now();
        record_issuance_deferral(&fixture.0, TEST_SNI, &cert_path, receipt).unwrap();
        assert!(load_cert_into_store(&fixture.0, TEST_SNI).unwrap());
        let good = fixture.0.store.get(TEST_SNI).unwrap();
        let assert_renewal_required = || {
            assert!(
                !reuse_or_deferred_certificate(&fixture.0, TEST_SNI, receipt).unwrap(),
                "an unusable pair must not be suppressed by the deferral"
            );
            assert!(Arc::ptr_eq(&good, &fixture.0.store.get(TEST_SNI).unwrap()));
        };

        fs::remove_file(&key_path).unwrap();
        assert_renewal_required();
        write_bytes_file(&key_path, key.serialize_pem().as_bytes(), 0o600).unwrap();

        let (_, other_key) = test_pair();
        write_bytes_file(&key_path, other_key.serialize_pem().as_bytes(), 0o600).unwrap();
        assert_renewal_required();

        write_bytes_file(&key_path, b"not a private key", 0o600).unwrap();
        assert_renewal_required();
        write_bytes_file(&key_path, key.serialize_pem().as_bytes(), 0o600).unwrap();

        let future_key = KeyPair::generate().unwrap();
        let mut future_params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
        future_params.not_before = rcgen::date_time_ymd(2099, 1, 1);
        future_params.not_after = rcgen::date_time_ymd(2100, 1, 1);
        fixture.write_pair(
            &future_params.self_signed(&future_key).unwrap(),
            &future_key,
        );
        assert_renewal_required();

        let expired_key = KeyPair::generate().unwrap();
        let mut expired_params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
        expired_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        expired_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        fixture.write_pair(
            &expired_params.self_signed(&expired_key).unwrap(),
            &expired_key,
        );
        assert_renewal_required();
    }

    #[cfg(unix)]
    #[test]
    fn deferral_deadline_is_capped_before_expiry_and_skipped_when_past() {
        let fixture = CertFixture::new();
        let (cert, key) = backdated_due_pair();
        fixture.write_pair(&cert, &key);
        let (cert_path, _) = cert_paths_for_sni(&fixture.0, TEST_SNI);
        let (_, not_after) = read_leaf_validity(&cert_path).unwrap();

        let almost_expired = not_after - Duration::from_secs(2 * 3600);
        record_issuance_deferral(&fixture.0, TEST_SNI, &cert_path, almost_expired).unwrap();
        assert_eq!(
            deferral_until(&fixture),
            Some(not_after - POST_ISSUANCE_EXPIRY_MARGIN)
        );

        fixture
            .0
            .deferrals
            .lock()
            .unwrap()
            .issuance
            .remove(TEST_SNI);
        let too_late = not_after - Duration::from_secs(1800);
        record_issuance_deferral(&fixture.0, TEST_SNI, &cert_path, too_late).unwrap();
        assert_eq!(deferral_until(&fixture), None);
    }

    #[test]
    fn renewal_timing_keeps_the_lead_within_the_observed_lifetime() {
        let issued = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for days in [90_u64, 6, 45, 64] {
            let lifetime = Duration::from_secs(days * 86_400);
            let expires = issued + lifetime;
            let point = renewal_point(issued, expires, 30).unwrap();
            assert!(point > issued, "{days}-day leaf renews at issuance");
            let expected_lead = Duration::from_secs(30 * 86_400).min(lifetime / 2);
            assert_eq!(expires.duration_since(point).unwrap(), expected_lead);
        }

        // A short-lived certificate is not due immediately after issuance.
        let issued = SystemTime::now() - Duration::from_secs(60);
        let expires = issued + Duration::from_secs(6 * 86_400);
        assert!(!should_renew(issued, expires, 30).unwrap());
        assert!(!should_renew(issued, expires, 6).unwrap());

        // Invalid validity spans fail closed.
        let issued = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert!(renewal_point(issued + Duration::from_secs(1), issued, 30).is_err());
        assert!(renewal_point(issued, issued, 30).is_err());
    }

    /// The ACME material is written through the secure file path, and
    /// Windows gives that path owner-only semantics: the material is
    /// written, and only the owner can read it.
    #[cfg(windows)]
    #[test]
    fn secure_file_output_writes_the_material_on_windows() {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "qpx-acme-secure-{}-{}-{}.pem",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_file(&path);
        write_bytes_file(&path, b"synthetic-acme-contents", 0o600)
            .expect("the ACME material must be written through the secure file path");
        assert_eq!(
            fs::read(&path).expect("read the ACME material"),
            b"synthetic-acme-contents"
        );
        let _ = fs::remove_file(&path);
    }

    /// A platform without owner-only semantics has no secure file, so the
    /// ACME material must fail closed and leave no output file behind.
    #[cfg(not(any(unix, windows)))]
    #[test]
    fn secure_file_output_fails_closed_without_owner_only_semantics() {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "qpx-acme-unsupported-{}-{}-{}.pem",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_file(&path);
        let err = write_bytes_file(&path, b"synthetic-acme-contents", 0o600).unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains(
                "secure file creation is not supported on this platform without owner-only file permissions"
            ),
            "ACME secure file output must fail closed without owner-only semantics: {message}"
        );
        assert!(
            !path.exists(),
            "ACME secure file output must not create output without owner-only semantics"
        );
        let _ = fs::remove_file(&path);
    }

    fn base_acme_config() -> AcmeConfig {
        AcmeConfig {
            enabled: true,
            challenge: "http-01".to_string(),
            directory_url: None,
            email: None,
            terms_of_service_agreed: false,
            http01_listen: None,
            dns_hook: None,
            renew_before_days: 30,
            failure_backoff_initial_secs: None,
            failure_backoff_max_secs: None,
        }
    }

    #[test]
    fn directory_url_is_trimmed_and_missing_or_blank_is_rejected() {
        let staging = "https://acme-staging-v02.api.letsencrypt.org/directory";
        let missing = "acme.directory_url must be set when acme.enabled=true";
        let cases: [(Option<String>, Result<&str, &str>); 3] = [
            (Some(format!("  {staging}  ")), Ok(staging)),
            (None, Err(missing)),
            (Some("   ".to_string()), Err(missing)),
        ];
        for (directory_url, expected) in cases {
            let config = AcmeConfig {
                directory_url,
                ..base_acme_config()
            };
            match expected {
                Ok(url) => assert_eq!(acme_directory_url(&config).expect("directory url"), url),
                Err(message) => {
                    let err = acme_directory_url(&config).expect_err("must fail");
                    assert!(err.to_string().contains(message), "unexpected error: {err}");
                }
            }
        }
    }

    #[test]
    fn tls_alpn01_challenge_cert_contains_acme_extension() {
        let digest = [7u8; 32];
        let cert = tls_alpn01_challenge_cert("acme.example", &digest).expect("cert");
        let der = cert.cert.first().expect("leaf");
        let (_, parsed) = x509_parser::parse_x509_certificate(der.as_ref()).expect("x509");
        let ext = parsed
            .extensions()
            .iter()
            .find(|ext| ext.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("acme extension");
        assert!(ext.critical);
        assert!(
            ext.value.contains(&7),
            "extension should contain challenge digest"
        );
    }

    #[tokio::test]
    async fn dns_hook_rejects_empty_and_unsuccessful_commands() {
        let deadline = Duration::from_secs(5);
        assert!(
            run_dns_hook("  ", "example.com", "value", deadline)
                .await
                .unwrap_err()
                .to_string()
                .contains("must not be empty")
        );
        assert!(
            run_dns_hook("exit 7", "example.com", "value", deadline)
                .await
                .unwrap_err()
                .to_string()
                .contains("failed with status")
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn dns_hook_windows_timeout_supervises_cmd() {
        let error = run_dns_hook(
            "ping -n 30 127.0.0.1 >NUL",
            "example.com",
            "value",
            Duration::from_secs(1),
        )
        .await
        .expect_err("hook must time out");
        assert!(error.to_string().contains("timed out"), "{error:#}");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn dns_hook_windows_cancellation_supervises_cmd() {
        let task = tokio::spawn(async {
            run_dns_hook(
                "ping -n 30 127.0.0.1 >NUL",
                "example.com",
                "value",
                Duration::from_secs(30),
            )
            .await
        });
        sleep(Duration::from_millis(250)).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[cfg(unix)]
    struct HookTreeFixture {
        path: PathBuf,
        pids: Vec<libc::pid_t>,
    }

    #[cfg(unix)]
    impl HookTreeFixture {
        fn new() -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            Self {
                path: std::env::temp_dir().join(format!(
                    "qpx-acme-hook-tree-{}-{}",
                    std::process::id(),
                    NEXT_ID.fetch_add(1, Ordering::Relaxed),
                )),
                pids: Vec::new(),
            }
        }

        fn command(&self, detached: bool) -> String {
            format!(
                "sleep 30 & descendant=$!; printf '%s %s\\n' \"$$\" \"$descendant\" > '{}'; {}",
                self.path.display(),
                if detached { "exit 0" } else { "wait" },
            )
        }

        async fn ready(&mut self) {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Ok(text) = fs::read_to_string(&self.path)
                        && text.ends_with('\n')
                    {
                        let pids = text
                            .split_whitespace()
                            .map(str::parse::<libc::pid_t>)
                            .collect::<std::result::Result<Vec<_>, _>>()
                            .expect("numeric hook pids");
                        if pids.len() == 2 {
                            self.pids = pids;
                            break;
                        }
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("hook reported shell and descendant pids");
        }

        async fn assert_stopped(&self) {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    // The direct child must be fully reaped, not merely a zombie.
                    // SAFETY: signal 0 only queries existence of a recorded pid.
                    let shell_gone = unsafe { libc::kill(self.pids[0], 0) } == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
                    if shell_gone && !Self::running(self.pids[1]) {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("hook shell reaped and descendant stopped");
        }

        fn running(pid: libc::pid_t) -> bool {
            // SAFETY: signal 0 does not alter the process.
            if unsafe { libc::kill(pid, 0) } == -1 {
                return false;
            }
            // Container PID 1 may not promptly reap orphaned grandchildren.
            // A zombie has exited and cannot run any hook work.
            #[cfg(target_os = "linux")]
            if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
                return !stat
                    .rsplit_once(") ")
                    .is_some_and(|(_, tail)| tail.starts_with('Z'));
            }
            true
        }
    }

    #[cfg(unix)]
    impl Drop for HookTreeFixture {
        fn drop(&mut self) {
            if self.pids.is_empty()
                && let Ok(text) = fs::read_to_string(&self.path)
            {
                self.pids = text
                    .split_whitespace()
                    .filter_map(|s| s.parse().ok())
                    .collect();
            }
            for &pid in &self.pids {
                if Self::running(pid) {
                    // SAFETY: these are processes created by this fixture; kill
                    // survivors on assertion failure and the successful-run test.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
            }
            let _ = fs::remove_file(&self.path);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dns_hook_timeout_and_cancellation_kill_tree_and_reap_shell() {
        for cancel in [false, true] {
            let mut fixture = HookTreeFixture::new();
            let command = fixture.command(false);
            if cancel {
                let task = tokio::spawn(async move {
                    run_dns_hook(&command, "example.com", "value", Duration::from_secs(30)).await
                });
                fixture.ready().await;
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                let error = run_dns_hook(&command, "example.com", "value", Duration::from_secs(1))
                    .await
                    .expect_err("hook must time out");
                assert!(error.to_string().contains("timed out"), "{error:#}");
                fixture.ready().await;
            }
            fixture.assert_stopped().await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dns_hook_success_preserves_detached_descendant() {
        let mut fixture = HookTreeFixture::new();
        run_dns_hook(
            &fixture.command(true),
            "example.com",
            "value",
            Duration::from_secs(5),
        )
        .await
        .expect("successful hook");
        fixture.ready().await;
        assert!(HookTreeFixture::running(fixture.pids[1]));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dns_hook_clear_uses_configured_timeout() {
        let mut fixture = CertFixture::new();
        fixture.0.dns_hook = Some(qpx_core::config::AcmeDnsHookConfig {
            set_command: "true".to_string(),
            clear_command: "sleep 30".to_string(),
            propagation_wait_secs: 0,
            timeout_secs: 1,
        });
        let started = std::time::Instant::now();
        cleanup_challenges(
            &fixture.0,
            vec![ChallengeCleanup::Dns01Record {
                domain: "example.com".to_string(),
                value: "txt-value".to_string(),
            }],
        )
        .await;
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dns_hook_receives_domain_and_txt_value_env() {
        let path = std::env::temp_dir().join(format!(
            "qpx-acme-dns-hook-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let command = format!(
            "printf '%s|%s' \"$QPX_ACME_DOMAIN\" \"$QPX_ACME_TXT_VALUE\" > {}",
            path.display()
        );
        run_dns_hook(&command, "example.com", "txt-value", Duration::from_secs(5))
            .await
            .expect("hook");
        let text = std::fs::read_to_string(&path).expect("read hook output");
        assert_eq!(text, "example.com|txt-value");
        let _ = std::fs::remove_file(path);
    }
    #[cfg(unix)]
    #[test]
    fn manager_pass_delay_wakes_at_earliest_active_deferral() {
        struct Case {
            issuance: &'static [(&'static str, i64)],
            failure: &'static [(&'static str, i64, u32)],
            at: i64,
            expected: Duration,
            sweep: bool,
        }
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let fixture = CertFixture::new();
        let state = &fixture.0;
        let secs = Duration::from_secs;
        let at = |offset: i64| {
            if offset >= 0 {
                now + Duration::from_secs(offset as u64)
            } else {
                now - Duration::from_secs(offset.unsigned_abs())
            }
        };
        let cases = [
            // No deadline: the pass keeps its hourly cadence.
            Case {
                issuance: &[],
                failure: &[],
                at: 0,
                expected: MANAGER_PASS_INTERVAL,
                sweep: false,
            },
            // Issuance deadlines: the earliest one wins.
            Case {
                issuance: &[
                    ("long-life.example", 2 * 3600),
                    ("soon.example", 30 * 60),
                    ("later.example", 5 * 3600),
                ],
                failure: &[],
                at: 0,
                expected: secs(30 * 60),
                sweep: false,
            },
            // A 62-minute expiry-bound deadline seen after the hourly pass leaves one
            // minute: that wakeup must not be replaced by another full hour of sleep.
            Case {
                issuance: &[
                    ("long-life.example", 2 * 3600),
                    ("soon.example", 62 * 60),
                    ("later.example", 5 * 3600),
                ],
                failure: &[],
                at: 61 * 60,
                expected: secs(60),
                sweep: false,
            },
            // A deadline that became due during a pass wakes once with a positive delay.
            Case {
                issuance: &[
                    ("long-life.example", 2 * 3600),
                    ("soon.example", 0),
                    ("later.example", 5 * 3600),
                ],
                failure: &[],
                at: 0,
                expected: MANAGER_WAKEUP_MIN_DELAY,
                sweep: false,
            },
            // An overdue deadline that outlives the pass's sweep wakes once; that pass
            // removes it, so the following delay is back to the hourly interval.
            Case {
                issuance: &[("expired.example", -1)],
                failure: &[],
                at: 0,
                expected: MANAGER_WAKEUP_MIN_DELAY,
                sweep: true,
            },
            // Failure deadlines follow the same earliest-deadline rule.
            Case {
                issuance: &[],
                failure: &[
                    ("later.example", 2 * 3600, 1),
                    ("soon.example", 30 * 60, 1),
                    ("later_still.example", 3 * 3600, 7),
                ],
                at: 0,
                expected: secs(30 * 60),
                sweep: false,
            },
            Case {
                issuance: &[],
                failure: &[
                    ("later.example", 2 * 3600, 1),
                    ("soon.example", 2 * 3600, 2),
                    ("later_still.example", 3 * 3600, 7),
                    ("near.example", 5 * 60, 1),
                ],
                at: 0,
                expected: secs(5 * 60),
                sweep: false,
            },
            // A deadline that expired during a pass is due now, not an hour from now.
            Case {
                issuance: &[],
                failure: &[("expired.example", -1, 1)],
                at: 0,
                expected: MANAGER_WAKEUP_MIN_DELAY,
                sweep: false,
            },
            // Expired issuance deadlines keep their existing minimum-wakeup behaviour.
            Case {
                issuance: &[("expired.example", -1)],
                failure: &[("expired.example", -1, 1)],
                at: 0,
                expected: MANAGER_WAKEUP_MIN_DELAY,
                sweep: false,
            },
        ];
        for case in cases {
            {
                let mut current = deferrals(state);
                current.issuance = case
                    .issuance
                    .iter()
                    .map(|&(sni, offset)| (sni.to_string(), at(offset)))
                    .collect();
                current.failure = case
                    .failure
                    .iter()
                    .map(|&(sni, offset, streak)| (sni.to_string(), (at(offset), streak)))
                    .collect();
            }
            assert_eq!(manager_pass_delay(state, at(case.at)), case.expected);
            if case.sweep {
                deferrals(state).sweep(at(case.at));
                assert_eq!(
                    manager_pass_delay(state, at(case.at)),
                    MANAGER_PASS_INTERVAL
                );
            }
        }
    }
    #[cfg(unix)]
    #[test]
    fn manager_pass_delay_schedules_only_future_ari_deadlines() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let fixture = CertFixture::new();
        let state = &fixture.0;
        let past = now - Duration::from_secs(60);

        // A started window is consumed by this pass's renewal attempt; the next
        // poll, not the past window, paces the loop.
        ari(state).record_window(TEST_SNI, past, Duration::from_secs(6 * 3600), now);
        assert_eq!(manager_pass_delay(state, now), MANAGER_PASS_INTERVAL);

        // A suppressed renewal must not turn the pass into a 1 ms spin: the
        // failure backoff deadline paces the retry.
        deferrals(state).record_failure(
            TEST_SNI,
            now,
            Duration::from_secs(300),
            FAILURE_BACKOFF_MAX,
        );
        assert_eq!(manager_pass_delay(state, now), Duration::from_secs(300));

        // The same holds while a post-issuance deferral keeps the due pair in service.
        deferrals(state).clear_failure(TEST_SNI);
        deferrals(state).record_issuance(TEST_SNI, now + Duration::from_secs(20 * 3600));
        assert_eq!(manager_pass_delay(state, now), MANAGER_PASS_INTERVAL);

        // A future window still wakes the pass at its own time.
        deferrals(state).issuance.remove(TEST_SNI);
        let renew_at = now + Duration::from_secs(600);
        ari(state).record_window(TEST_SNI, renew_at, Duration::from_secs(6 * 3600), now);
        assert_eq!(manager_pass_delay(state, now), Duration::from_secs(600));
    }

    #[cfg(unix)]
    #[test]
    fn expired_deferrals_are_swept_even_when_their_sni_is_not_visited() {
        let now = SystemTime::now();
        let fixture = CertFixture::new();
        let state = &fixture.0;
        {
            let mut current = deferrals(state);
            current
                .issuance
                .insert("gone.example".to_string(), now - Duration::from_secs(1));
            current.issuance.insert(
                "active.example".to_string(),
                now + Duration::from_secs(3600),
            );
        }
        deferrals(state).sweep(now);
        let current = deferrals(state);
        assert!(!current.issuance.contains_key("gone.example"));
        assert_eq!(
            current.issuance.get("active.example"),
            Some(&(now + Duration::from_secs(3600)))
        );
    }
    #[cfg(unix)]
    #[test]
    fn cert_stores_drop_entries_outside_desired_snis() {
        let fixture = CertFixture::new();
        let (cert, key) = test_pair();
        fixture.write_pair(&cert, &key);
        load_cert_into_store(&fixture.0, TEST_SNI).unwrap();

        let retired = "retired.example";
        let (retired_cert, retired_key) = test_pair();
        let (cert_path, key_path) = cert_paths_for_sni(&fixture.0, retired);
        ensure_dir(cert_path.parent().unwrap(), 0o700).unwrap();
        write_bytes_file(&key_path, retired_key.serialize_pem().as_bytes(), 0o600).unwrap();
        write_bytes_file(&cert_path, retired_cert.pem().as_bytes(), 0o644).unwrap();
        load_cert_into_store(&fixture.0, retired).unwrap();

        assert!(fixture.0.store.get(TEST_SNI).is_some());
        assert!(fixture.0.store.get(retired).is_some());
        #[cfg(feature = "http3")]
        {
            assert!(fixture.0.quic_store.get(TEST_SNI).is_some());
            assert!(fixture.0.quic_store.get(retired).is_some());
        }

        let desired: HashSet<String> = [TEST_SNI.to_string()].into_iter().collect();
        fixture.0.store.retain_snis(&desired);
        #[cfg(feature = "http3")]
        fixture.0.quic_store.retain_snis(&desired);

        assert!(fixture.0.store.get(TEST_SNI).is_some());
        assert!(fixture.0.store.get(retired).is_none());
        #[cfg(feature = "http3")]
        {
            assert!(fixture.0.quic_store.get(TEST_SNI).is_some());
            assert!(fixture.0.quic_store.get(retired).is_none());
        }
    }

    #[cfg(unix)]
    struct FixedConfigProvider(Arc<Config>);

    #[cfg(unix)]
    impl ConfigProvider for FixedConfigProvider {
        fn current_operational_config(&self) -> Arc<Config> {
            Arc::clone(&self.0)
        }
    }

    #[cfg(unix)]
    fn manager_config(dir: &Path, name: &str, sni: &str) -> Config {
        let config_path = dir.join(format!("{name}.yaml"));
        fs::write(
            &config_path,
            format!(
                r#"state_dir: {}
acme:
  enabled: true
  terms_of_service_agreed: true
  directory_url: https://acme.example/directory
  challenge: http-01
  http01_listen: 127.0.0.1:18080
edges:
- kind: reverse
  name: {name}
  listen: 127.0.0.1:18081
  tls:
    certificates:
    - sni: {sni}
  routes:
  - match:
      path:
      - /**
    target:
      type: upstream
      upstreams:
      - http://127.0.0.1:18082
"#,
                dir.display(),
            ),
        )
        .unwrap();
        qpx_core::config::load_config(&config_path).unwrap()
    }

    #[cfg(unix)]
    struct ManagerFixture {
        state: Arc<AcmeRuntime>,
        dir: PathBuf,
    }

    #[cfg(unix)]
    impl ManagerFixture {
        fn new(desired_sni: &str) -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let base = fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp dir");
            let dir = base.join(format!(
                "qpx-acme-manager-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ));
            ensure_dir(&dir, 0o700).unwrap();
            let config = manager_config(&dir, "desired", desired_sni);
            let state = Arc::new(AcmeRuntime {
                operational_config_provider: Arc::new(FixedConfigProvider(Arc::new(config))),
                directory_url: "http://127.0.0.1:1/directory".to_string(),
                challenge: "http-01".to_string(),
                renew_before_days: 30,
                contact_email: None,
                tos_agreed: true,
                http01_listen: None,
                dns_hook: None,
                account_path: dir.join("account.json"),
                certs_dir: dir.clone(),
                failure_backoff_initial: FAILURE_BACKOFF_INITIAL,
                failure_backoff_max: FAILURE_BACKOFF_MAX,
                store: Arc::new(AcmeCertStore::new()),
                #[cfg(feature = "http3")]
                quic_store: Arc::new(crate::AcmeQuicCertStore::new()),
                tokens: Arc::new(Http01TokenStore::new()),
                tls_alpn01: Arc::new(TlsAlpn01CertStore::new()),
                deferrals: Mutex::new(Deferrals::default()),
                ari: Mutex::new(AriSchedules::default()),
            });
            Self { state, dir }
        }
    }

    #[cfg(unix)]
    impl Drop for ManagerFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn account_for_another_directory_is_rejected() {
        let path = Path::new("account.json");
        let configured = "https://acme.example/directory";
        let stored = |directory: serde_json::Value| serde_json::json!({ "directory": directory });
        assert!(
            ensure_account_directory(
                path,
                configured,
                &stored("https://acme.example/directory/".into())
            )
            .is_ok()
        );
        let error = ensure_account_directory(
            path,
            configured,
            &stored("https://staging.example/directory".into()),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("https://staging.example/directory") && error.contains(configured),
            "{error}"
        );
        assert!(
            ensure_account_directory(path, configured, &stored(serde_json::Value::Null)).is_ok()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn manager_drops_retired_snis_while_account_init_fails() {
        qpx_core::tls::init_rustls_crypto_provider().unwrap();
        let retired = "retired.example";
        let fixture = ManagerFixture::new("desired.example");
        let state = Arc::clone(&fixture.state);

        let (cert, key) = test_pair();
        let (cert_path, key_path) = cert_paths_for_sni(&state, retired);
        ensure_dir(cert_path.parent().unwrap(), 0o700).unwrap();
        write_bytes_file(&key_path, key.serialize_pem().as_bytes(), 0o600).unwrap();
        write_bytes_file(&cert_path, cert.pem().as_bytes(), 0o644).unwrap();
        assert!(load_cert_into_store(&state, retired).unwrap());
        assert!(state.store.get(retired).is_some());
        #[cfg(feature = "http3")]
        assert!(state.quic_store.get(retired).is_some());

        // A valid pair restored after startup must be loaded even though
        // account init will keep failing; the loader still validates it.
        let desired = "desired.example";
        let (cert_path, key_path) = cert_paths_for_sni(&state, desired);
        ensure_dir(cert_path.parent().unwrap(), 0o700).unwrap();
        write_bytes_file(&key_path, key.serialize_pem().as_bytes(), 0o600).unwrap();
        write_bytes_file(&cert_path, cert.pem().as_bytes(), 0o644).unwrap();

        // Nonempty, malformed credentials make account init fail locally, before
        // any ACME client or network access, while retention must still run.
        fs::write(&state.account_path, b"not-json").unwrap();

        let task = tokio::spawn(run_manager(Arc::clone(&state)));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut dropped = false;
        while tokio::time::Instant::now() < deadline {
            let tls_dropped = state.store.get(retired).is_none();
            #[cfg(feature = "http3")]
            let quic_dropped = state.quic_store.get(retired).is_none();
            #[cfg(not(feature = "http3"))]
            let quic_dropped = true;
            if tls_dropped && quic_dropped {
                dropped = true;
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(fs::read(&state.account_path).unwrap(), b"not-json");
        assert!(
            dropped,
            "retired SNI must be dropped while account init fails"
        );
        assert!(
            state.store.get(desired).is_some(),
            "desired pair restored after startup must be reused while account init fails"
        );
        #[cfg(feature = "http3")]
        assert!(state.quic_store.get(desired).is_some());
        assert!(state.store.get(retired).is_none());
        #[cfg(feature = "http3")]
        assert!(state.quic_store.get(retired).is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn manager_loads_due_local_pair_while_account_init_fails() {
        qpx_core::tls::init_rustls_crypto_provider().unwrap();
        let desired = "desired.example";
        let fixture = ManagerFixture::new(desired);
        let state = Arc::clone(&fixture.state);

        // A restored, still-valid pair inside its renewal window must be served
        // without an issuance deferral or an available CA account.
        let (cert, key) = backdated_due_pair_for_sni(desired);
        let (cert_path, key_path) = cert_paths_for_sni(&state, desired);
        ensure_dir(cert_path.parent().unwrap(), 0o700).unwrap();
        write_bytes_file(&key_path, key.serialize_pem().as_bytes(), 0o600).unwrap();
        write_bytes_file(&cert_path, cert.pem().as_bytes(), 0o644).unwrap();
        fs::write(&state.account_path, b"not-json").unwrap();

        let task = tokio::spawn(run_manager(Arc::clone(&state)));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut loaded = false;
        while tokio::time::Instant::now() < deadline {
            let tls_loaded = state.store.get(desired).is_some();
            #[cfg(feature = "http3")]
            let quic_loaded = state.quic_store.get(desired).is_some();
            #[cfg(not(feature = "http3"))]
            let quic_loaded = true;
            if tls_loaded && quic_loaded {
                loaded = true;
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(
            loaded,
            "due but valid local pair must be served while account init fails"
        );
        #[cfg(feature = "http3")]
        assert!(state.quic_store.get(desired).is_some());
        {
            let current = deferrals(&state);
            assert!(current.issuance.is_empty());
            assert!(current.failure.is_empty());
        }
    }

    #[cfg(unix)]
    struct SwappingConfigProvider {
        initial: Arc<Config>,
        updated: Arc<Config>,
        reads: AtomicU64,
    }

    #[cfg(unix)]
    impl ConfigProvider for SwappingConfigProvider {
        fn current_operational_config(&self) -> Arc<Config> {
            // The operator swaps A for B while account init is in flight: only
            // reads after that init (the post-init pass) may see B.
            if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
                Arc::clone(&self.initial)
            } else {
                Arc::clone(&self.updated)
            }
        }
    }

    #[cfg(unix)]
    fn base64url_no_pad(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
        for chunk in bytes.chunks(3) {
            let word = (u32::from(chunk[0]) << 16)
                | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
                | u32::from(chunk.get(2).copied().unwrap_or(0));
            out.push(char::from(TABLE[((word >> 18) & 63) as usize]));
            out.push(char::from(TABLE[((word >> 12) & 63) as usize]));
            if chunk.len() > 1 {
                out.push(char::from(TABLE[((word >> 6) & 63) as usize]));
            }
            if chunk.len() > 2 {
                out.push(char::from(TABLE[(word & 63) as usize]));
            }
        }
        out
    }

    #[cfg(unix)]
    fn write_offline_account(state: &AcmeRuntime) {
        let key = KeyPair::generate().unwrap();
        // Cached ACME URLs let credentials restore without fetching a directory,
        // so account init succeeds locally and never contacts a CA.
        let credentials = format!(
            r#"{{"id":"acct","key_pkcs8":"{}","directory":null,"urls":{{"newNonce":"http://127.0.0.1:1/nonce","newAccount":"http://127.0.0.1:1/account","newOrder":"http://127.0.0.1:1/order"}}}}"#,
            base64url_no_pad(&key.serialize_der())
        );
        fs::write(&state.account_path, credentials).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn manager_rereads_config_after_account_init_before_issuance() {
        qpx_core::tls::init_rustls_crypto_provider().unwrap();
        let retired = "retired.example";
        let desired = "desired.example";
        let mut fixture = ManagerFixture::new(desired);
        let provider = Arc::new(SwappingConfigProvider {
            initial: Arc::new(manager_config(&fixture.dir, "retired", retired)),
            updated: Arc::new(manager_config(&fixture.dir, "desired", desired)),
            reads: AtomicU64::new(0),
        });
        Arc::get_mut(&mut fixture.state)
            .unwrap()
            .operational_config_provider = provider.clone();
        let state = Arc::clone(&fixture.state);

        // Both pairs are valid and not due, so no issuance can place a CA order.
        for sni in [retired, desired] {
            let (cert, key) = pair_for_sni(sni);
            write_pair_for_sni(&state, sni, &cert, &key);
            assert!(load_cert_into_store(&state, sni).unwrap());
            #[cfg(feature = "http3")]
            assert!(state.quic_store.get(sni).is_some());
        }
        write_offline_account(&state);

        let task = tokio::spawn(run_manager(Arc::clone(&state)));
        let observed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                #[cfg(feature = "http3")]
                let quic_retired_dropped = state.quic_store.get(retired).is_none();
                #[cfg(not(feature = "http3"))]
                let quic_retired_dropped = true;
                if state.store.get(retired).is_none()
                    && quic_retired_dropped
                    && state.store.get(desired).is_some()
                    && provider.reads.load(Ordering::SeqCst) >= 2
                {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(
            observed.is_ok(),
            "post-init pass must re-read config B promptly"
        );
        assert!(state.store.get(retired).is_none());
        #[cfg(feature = "http3")]
        assert!(state.quic_store.get(retired).is_none());
        assert!(state.store.get(desired).is_some());
        assert!(provider.reads.load(Ordering::SeqCst) >= 2);
    }

    #[cfg(unix)]
    #[test]
    fn failure_backoff_for_streak_doubles_and_caps() {
        assert_eq!(
            failure_backoff_for_streak(FAILURE_BACKOFF_INITIAL, FAILURE_BACKOFF_MAX, 1),
            Duration::from_secs(3600)
        );
        assert_eq!(
            failure_backoff_for_streak(FAILURE_BACKOFF_INITIAL, FAILURE_BACKOFF_MAX, 2),
            Duration::from_secs(2 * 3600)
        );
        assert_eq!(
            failure_backoff_for_streak(FAILURE_BACKOFF_INITIAL, FAILURE_BACKOFF_MAX, 3),
            Duration::from_secs(4 * 3600)
        );
        assert_eq!(
            failure_backoff_for_streak(FAILURE_BACKOFF_INITIAL, FAILURE_BACKOFF_MAX, 4),
            Duration::from_secs(8 * 3600)
        );
        assert_eq!(
            failure_backoff_for_streak(FAILURE_BACKOFF_INITIAL, FAILURE_BACKOFF_MAX, 5),
            Duration::from_secs(16 * 3600)
        );
        assert_eq!(
            failure_backoff_for_streak(FAILURE_BACKOFF_INITIAL, FAILURE_BACKOFF_MAX, 6),
            FAILURE_BACKOFF_MAX
        );
        assert_eq!(
            failure_backoff_for_streak(FAILURE_BACKOFF_INITIAL, FAILURE_BACKOFF_MAX, u32::MAX),
            FAILURE_BACKOFF_MAX
        );
        // Custom bounds keep the same doubling shape with their own ceiling.
        let initial = Duration::from_secs(10);
        let max = Duration::from_secs(25);
        assert_eq!(failure_backoff_for_streak(initial, max, 1), initial);
        assert_eq!(
            failure_backoff_for_streak(initial, max, 2),
            Duration::from_secs(20)
        );
        assert_eq!(failure_backoff_for_streak(initial, max, 3), max);
        assert_eq!(failure_backoff_for_streak(initial, max, u32::MAX), max);
    }

    #[cfg(unix)]
    #[test]
    fn failure_deferral_uses_configured_backoff_bounds() {
        let mut fixture = CertFixture::new();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        // Simulate config-resolved bounds: init() copies the effective
        // AcmeConfig durations onto the runtime, and the deferral deadline
        // must follow the configured initial rather than the default hour.
        let configured_initial = Duration::from_secs(60);
        let configured_max = Duration::from_secs(120);
        fixture.0.failure_backoff_initial = configured_initial;
        fixture.0.failure_backoff_max = configured_max;
        let state = &fixture.0;
        record_failure(state, TEST_SNI, now);
        assert_eq!(
            failure_entry(&fixture, TEST_SNI),
            Some((now + configured_initial, 1))
        );
        record_failure(state, TEST_SNI, now + configured_initial);
        assert_eq!(
            failure_entry(&fixture, TEST_SNI),
            Some((now + configured_initial + configured_max, 2))
        );
    }

    #[cfg(unix)]
    #[test]
    fn failure_deferrals_are_per_sni_and_cleared() {
        let fixture = CertFixture::new();
        let state = &fixture.0;
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let other = "other.example";

        assert!(!deferrals(state).failure_active(TEST_SNI, now));
        record_failure(state, "ACME.Example", now);
        assert_eq!(
            failure_entry(&fixture, TEST_SNI),
            Some((now + FAILURE_BACKOFF_INITIAL, 1))
        );
        assert!(deferrals(state).failure_active(TEST_SNI, now + Duration::from_secs(1)));
        assert!(!deferrals(state).failure_active(TEST_SNI, now + FAILURE_BACKOFF_INITIAL));
        assert!(!deferrals(state).failure_active(other, now));

        record_failure(state, TEST_SNI, now + FAILURE_BACKOFF_INITIAL);
        assert_eq!(
            failure_entry(&fixture, TEST_SNI),
            Some((now + 3 * FAILURE_BACKOFF_INITIAL, 2))
        );
        record_failure(state, other, now);
        assert_eq!(
            failure_entry(&fixture, other),
            Some((now + FAILURE_BACKOFF_INITIAL, 1))
        );

        deferrals(state).clear_failure(TEST_SNI);
        assert_eq!(failure_entry(&fixture, TEST_SNI), None);
        assert!(deferrals(state).failure_active(other, now));

        {
            let mut current = deferrals(state);
            current
                .failure
                .insert("saturated.example".to_string(), (now, u32::MAX));
        }
        record_failure(state, "saturated.example", now);
        assert_eq!(
            failure_entry(&fixture, "saturated.example"),
            Some((now + FAILURE_BACKOFF_MAX, u32::MAX))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_reuse_clears_failure_deferral_within_and_after_backoff() {
        qpx_core::tls::init_rustls_crypto_provider().unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for offset in [
            Duration::from_secs(60),
            FAILURE_BACKOFF_INITIAL + Duration::from_secs(1),
        ] {
            let fixture = CertFixture::new();
            let (cert, key) = test_pair();
            fixture.write_pair(&cert, &key);
            write_offline_account(&fixture.0);
            let account = load_or_create_account(&fixture.0).await.unwrap();
            record_failure(&fixture.0, TEST_SNI, now);
            let at = now + offset;
            assert_eq!(
                deferrals(&fixture.0).failure_active(TEST_SNI, at),
                offset < FAILURE_BACKOFF_INITIAL
            );
            assert!(fixture.0.store.get(TEST_SNI).is_none());

            // Offline account: success proves no CA order was attempted.
            ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || at)
                .await
                .unwrap();

            assert!(fixture.0.store.get(TEST_SNI).is_some());
            assert_eq!(failure_entry(&fixture, TEST_SNI), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn failure_deferrals_drop_retired_snis() {
        let fixture = CertFixture::new();
        let desired: HashSet<String> = ["desired.example".to_string()].into_iter().collect();
        {
            let mut current = deferrals(&fixture.0);
            current
                .failure
                .insert("desired.example".to_string(), (UNIX_EPOCH, 1));
            current
                .failure
                .insert("retired.example".to_string(), (UNIX_EPOCH, 3));
        }
        deferrals(&fixture.0).retain_desired(&desired);
        let current = deferrals(&fixture.0);
        assert_eq!(
            current.failure.get("desired.example"),
            Some(&(UNIX_EPOCH, 1))
        );
        assert!(!current.failure.contains_key("retired.example"));
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn failure_backoff_starts_at_failure_completion_not_pass_start() {
        qpx_core::tls::init_rustls_crypto_provider().unwrap();
        let mut fixture = CertFixture::new();
        let ca = FakeAcmeCa::start(&fixture.0.certs_dir);
        fixture.0.directory_url = ca.directory_url.clone();
        let account = ca.account().await;
        let pass_start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let eligibility = pass_start + Duration::from_secs(60);
        let ca_work = Duration::from_secs(90);
        let completion = eligibility + ca_work;
        let reads = std::cell::Cell::new(0usize);
        // Reads in order: local reuse, per-SNI eligibility, failure completion.
        // The last two must differ or this test cannot detect a deadline dated
        // at eligibility time instead of completion time.
        let clock = || {
            let read = reads.get();
            reads.set(read + 1);
            match read {
                0 => pass_start,
                1 => eligibility,
                _ => completion,
            }
        };

        ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, clock)
            .await
            .unwrap_err();

        assert_eq!(reads.get(), 3);
        assert_eq!(
            failure_entry(&fixture, TEST_SNI),
            Some((completion + FAILURE_BACKOFF_INITIAL, 1)),
            "deadline must start when the failing CA attempt completes"
        );
    }

    #[test]
    fn ari_window_selects_a_stable_point_inside_the_window() {
        let start = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let end = start + Duration::from_secs(3600);
        let not_after = end + Duration::from_secs(86_400);
        let now = start - Duration::from_secs(60);
        let point = ari_renewal_time(start, end, not_after, now, "aki.serial").expect("window");
        assert!(point >= start && point < end, "{point:?}");
        assert_eq!(
            Some(point),
            ari_renewal_time(start, end, not_after, now, "aki.serial")
        );
        assert_ne!(
            Some(point),
            ari_renewal_time(start, end, not_after, now, "other.serial")
        );
    }

    #[test]
    fn ari_window_rules_prefer_now_and_ignore_unusable_windows() {
        let start = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let end = start + Duration::from_secs(3600);
        let not_after = end + Duration::from_secs(86_400);
        let now = start + Duration::from_secs(10);
        // A window that already started asks for renewal now.
        assert_eq!(
            Some(now),
            ari_renewal_time(start, end, not_after, now, "id")
        );
        // Empty and expiry-reaching windows add no information.
        assert_eq!(None, ari_renewal_time(start, start, not_after, now, "id"));
        assert_eq!(None, ari_renewal_time(start, end, end, now, "id"));
    }

    #[test]
    fn ari_window_overrides_the_fallback_only_before_expiry() {
        let not_before = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let not_after = not_before + Duration::from_secs(90 * 86_400);
        let now = not_before + Duration::from_secs(30 * 86_400);
        let day = Duration::from_secs(86_400);
        // The CA may ask for an early renewal...
        assert!(should_renew_at(not_before, not_after, 30, Some(now - day), now).unwrap());
        // ...or delay past the operator's lead...
        assert!(!should_renew_at(not_before, not_after, 30, Some(now + day), now).unwrap());
        // ...but a window reaching past expiry is ignored, so the fallback decides.
        let late = not_after - Duration::from_secs(12 * 3600);
        let near_expiry = not_after - Duration::from_secs(3600);
        assert!(!should_renew_at(not_before, not_after, 30, Some(near_expiry), late).unwrap());
        assert!(should_renew_at(not_before, not_after, 30, Some(not_after + day), late).unwrap());
        // Without ARI the operator's lead decides.
        assert!(should_renew_at(not_before, not_after, 30, None, now + 30 * day).unwrap());
    }

    #[test]
    fn ari_schedule_clamps_the_poll_hint() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let renew_at = now + Duration::from_secs(3600);
        let mut schedules = AriSchedules::default();
        schedules.record_window("Example.COM", renew_at, Duration::from_secs(1), now);
        assert_eq!(Some(renew_at), schedules.renew_at("example.com"));
        assert!(!schedules.poll_due("example.com", now + ARI_POLL_FLOOR - Duration::from_secs(1)));
        assert!(schedules.poll_due("example.com", now + ARI_POLL_FLOOR));
        schedules.record_window(
            "example.com",
            renew_at,
            Duration::from_secs(7 * 86_400),
            now,
        );
        assert!(schedules.poll_due("example.com", now + ARI_POLL_CEILING));
        assert!(!schedules.poll_due(
            "example.com",
            now + ARI_POLL_CEILING - Duration::from_secs(1)
        ));
    }

    #[test]
    fn ari_failure_backoff_grows_to_the_ceiling_and_keeps_the_window() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let renew_at = now + Duration::from_secs(3600);
        let mut schedules = AriSchedules::default();
        schedules.record_window("sni", renew_at, Duration::from_secs(120), now);
        schedules.record_failure("sni", now);
        assert_eq!(Some(renew_at), schedules.renew_at("sni"));
        assert!(!schedules.poll_due(
            "sni",
            now + ARI_ERROR_BACKOFF_INITIAL - Duration::from_secs(1)
        ));
        assert!(schedules.poll_due("sni", now + ARI_ERROR_BACKOFF_INITIAL));
        for _ in 0..40 {
            schedules.record_failure("sni", now);
        }
        assert!(schedules.poll_due("sni", now + ARI_ERROR_BACKOFF_MAX));
        assert!(!schedules.poll_due("sni", now + ARI_ERROR_BACKOFF_MAX - Duration::from_secs(1)));
    }

    #[test]
    fn ari_unsupported_stops_polling_and_retention_drops_retired_names() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mut schedules = AriSchedules::default();
        schedules.record_window("a", now, Duration::from_secs(120), now);
        schedules.record_window("b", now, Duration::from_secs(120), now);
        schedules.retain_desired(&HashSet::from(["a".to_string()]));
        assert!(schedules.renew_at("b").is_none());
        schedules.record_unsupported();
        assert!(schedules.is_unsupported());
        assert!(schedules.renew_at("a").is_none());
    }
}
