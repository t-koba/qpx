use crate::dns_hook::run_dns_hook;
use crate::paths::{ensure_dir, leaf_validity, read_leaf_validity, sanitize_sni, write_bytes_file};
use crate::schedule::{ari, ari_renewal_time, deferrals, offset_to_system_time, should_renew_at};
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
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::time::sleep;
use tracing::{info, warn};

const POST_ISSUANCE_DEFERRAL: Duration = Duration::from_secs(24 * 3600);
const POST_ISSUANCE_EXPIRY_MARGIN: Duration = Duration::from_secs(3600);
const MANAGER_PASS_INTERVAL: Duration = Duration::from_secs(3600);
const MANAGER_WAKEUP_MIN_DELAY: Duration = Duration::from_millis(1);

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

#[cfg(test)]
mod tests;
