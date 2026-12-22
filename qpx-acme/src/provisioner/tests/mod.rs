use super::*;
#[cfg(unix)]
use crate::ConfigProvider;
#[cfg(unix)]
use crate::schedule::{AriSchedules, Deferrals};
#[cfg(unix)]
use crate::store::{AcmeCertStore, Http01TokenStore, TlsAlpn01CertStore};
#[cfg(unix)]
#[cfg(unix)]
use std::sync::Mutex;
#[cfg(unix)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

#[cfg(test)]
mod certificate_store;

#[cfg(test)]
mod challenge;

#[cfg(test)]
mod config;

#[cfg(test)]
mod deferral;

#[cfg(test)]
mod dns_hook;

#[cfg(test)]
mod manager;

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
fn write_pair_for_sni(state: &AcmeRuntime, sni: &str, cert: &rcgen::Certificate, key: &KeyPair) {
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

#[cfg(unix)]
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
                        let requested = jws_payload(body).as_deref().and_then(acme_dns_identifier);
                        if success_sni.is_some() && success_sni.as_deref() == requested.as_deref() {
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
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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
