//! Combined access-log line formatting and the snapshot it renders.

use super::*;

#[derive(Debug)]
pub(crate) struct AccessLogSnapshot {
    pub(crate) remote_addr: SocketAddr,
    pub(crate) kind: &'static str,
    pub(crate) name: Arc<str>,
    pub(crate) method: http::Method,
    pub(crate) uri: String,
    pub(crate) version: http::Version,
    pub(crate) host: Option<http::HeaderValue>,
    pub(crate) referer: Option<String>,
    pub(crate) user_agent: Option<http::HeaderValue>,
}

pub(crate) fn append_escaped(line: &mut Vec<u8>, value: &[u8]) {
    for byte in value {
        if *byte == b'"' || *byte == b'\\' {
            line.push(b'\\');
        }
        line.push(*byte);
    }
}

pub(crate) fn append_quoted(line: &mut Vec<u8>, value: &[u8]) {
    line.push(b'"');
    append_escaped(line, value);
    line.push(b'"');
}

pub(crate) fn append_u64(line: &mut Vec<u8>, mut value: u64) {
    let mut digits = [0_u8; 20];
    let mut index = digits.len();
    loop {
        index -= 1;
        digits[index] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    line.extend_from_slice(&digits[index..]);
}

pub(crate) fn append_fixed_width(line: &mut Vec<u8>, mut value: u32, width: usize) {
    let mut digits = [b'0'; 10];
    let start = digits.len() - width;
    for index in (start..digits.len()).rev() {
        digits[index] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    line.extend_from_slice(&digits[start..]);
}

pub(crate) fn http_version_label(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_11 => "HTTP/1.1",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/?",
    }
}

/// The number of bytes the response declares it carries.
///
/// The declaration is read through the owner, so a comma list of equal
/// members is one length and a declaration the owner refuses names no
/// length, which the access log records as no bytes.
pub(crate) fn declared_response_bytes(headers: &Headers) -> u64 {
    headers
        .declared_content_length()
        .ok()
        .flatten()
        .unwrap_or(0)
}

pub(crate) struct TimestampPrefixCache {
    pub(crate) monotonic_base: Instant,
    pub(crate) unix_base_micros: u128,
    pub(crate) calibrated: bool,
    pub(crate) seconds: i64,
    pub(crate) prefix: String,
}

thread_local! {
    static TIMESTAMP_PREFIX: std::cell::RefCell<TimestampPrefixCache> =
        std::cell::RefCell::new(TimestampPrefixCache {
            monotonic_base: Instant::now(),
            unix_base_micros: 0,
            calibrated: false,
            seconds: i64::MIN,
            prefix: String::with_capacity(20),
        });
}

pub(crate) fn append_utc_timestamp(line: &mut Vec<u8>, completed: Instant) {
    TIMESTAMP_PREFIX.with(|cached| {
        let mut cached = cached.borrow_mut();
        let since_calibration = completed.checked_duration_since(cached.monotonic_base);
        if !cached.calibrated
            || since_calibration.is_none()
            || since_calibration.is_some_and(|elapsed| elapsed.as_secs() >= 1)
        {
            cached.monotonic_base = completed;
            cached.unix_base_micros = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_micros();
            cached.calibrated = true;
        }
        let unix_micros = cached.unix_base_micros
            + completed
                .checked_duration_since(cached.monotonic_base)
                .unwrap_or_default()
                .as_micros();
        let seconds = (unix_micros / 1_000_000).min(i64::MAX as u128) as i64;
        if cached.seconds != seconds {
            cached.seconds = seconds;
            cached.prefix.clear();
            append_utc_second(&mut cached.prefix, seconds);
        }
        line.extend_from_slice(cached.prefix.as_bytes());
        line.push(b'.');
        append_fixed_width(line, (unix_micros % 1_000_000) as u32, 6);
        line.push(b'Z');
    });
}

pub(crate) fn append_utc_second(output: &mut String, seconds: i64) {
    use std::fmt::Write as _;

    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let shifted_days = days + 719_468;
    let era = if shifted_days >= 0 {
        shifted_days
    } else {
        shifted_days - 146_096
    } / 146_097;
    let day_of_era = shifted_days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    let _ = write!(
        output,
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
    );
}

pub(crate) fn emit_direct_combined_access_log(
    snapshot: &CombinedRequestTemplate,
    status: StatusCode,
    elapsed: std::time::Duration,
    completed: Instant,
    bytes_out: u64,
) -> bool {
    crate::logging::write_direct_combined_access_log(|line| {
        line.extend_from_slice(&snapshot.remote_prefix);
        append_utc_timestamp(line, completed);
        line.extend_from_slice(&snapshot.request_suffix);
        append_u64(line, status.as_u16() as u64);
        line.push(b' ');
        append_u64(line, bytes_out);
        line.extend_from_slice(&snapshot.metadata_suffix);
        let elapsed_micros = elapsed.as_micros().min(u64::MAX as u128) as u64;
        append_u64(line, elapsed_micros / 1_000);
        line.push(b'.');
        append_fixed_width(line, (elapsed_micros % 1_000) as u32, 3);
        line.push(b'\n');
    })
}

#[derive(Debug)]
pub(crate) struct CombinedRequestTemplate {
    pub(crate) remote_prefix: Arc<[u8]>,
    pub(crate) method: http::Method,
    // Retain only the sanitized URI in the cross-request template cache.
    // Userinfo-bearing requests miss the cache rather than persisting credentials.
    pub(crate) uri: Option<http::Uri>,
    pub(crate) version: http::Version,
    pub(crate) referer: Option<http::HeaderValue>,
    pub(crate) user_agent: Option<http::HeaderValue>,
    pub(crate) request_suffix: Arc<[u8]>,
    pub(crate) metadata_suffix: Arc<[u8]>,
}

impl CombinedRequestTemplate {
    pub(crate) fn matches<ReqBody>(
        &self,
        request: &Request<ReqBody>,
        referer: Option<&http::HeaderValue>,
        user_agent: Option<&http::HeaderValue>,
    ) -> bool {
        self.method == *request.method()
            && self.uri.as_ref().is_some_and(|uri| uri == request.uri())
            && self.version == request.version()
            && self.referer.as_ref() == referer
            && self.user_agent.as_ref() == user_agent
    }

    pub(crate) fn build<ReqBody>(
        request: &Request<ReqBody>,
        referer: Option<&http::HeaderValue>,
        user_agent: Option<&http::HeaderValue>,
        remote_prefix: Arc<[u8]>,
        redact_query_keys: &[String],
    ) -> Self {
        let mut request_suffix = Vec::with_capacity(96);
        request_suffix.extend_from_slice(b"] \"");
        request_suffix.extend_from_slice(request.method().as_str().as_bytes());
        request_suffix.push(b' ');
        let raw_uri = request.uri().to_string();
        let redacted =
            redact_request_target(request.method().as_str(), &raw_uri, redact_query_keys);
        append_escaped(&mut request_suffix, redacted.as_bytes());
        let uri = (redact_request_target(request.method().as_str(), &raw_uri, &[]) == raw_uri)
            .then(|| request.uri().clone());
        request_suffix.push(b' ');
        request_suffix.extend_from_slice(http_version_label(request.version()).as_bytes());
        request_suffix.extend_from_slice(b"\" ");

        let mut metadata_suffix = Vec::with_capacity(64);
        metadata_suffix.push(b' ');
        let referer_bytes = referer
            .and_then(|value| value.to_str().ok())
            .map(|value| redact_uri_query_keys(value, redact_query_keys))
            .unwrap_or_default();
        append_quoted(
            &mut metadata_suffix,
            if referer_bytes.is_empty() {
                b"-"
            } else {
                referer_bytes.as_bytes()
            },
        );
        metadata_suffix.push(b' ');
        let user_agent_bytes = user_agent
            .map(http::HeaderValue::as_bytes)
            .unwrap_or_default();
        append_quoted(
            &mut metadata_suffix,
            if user_agent_bytes.is_empty() {
                b"-"
            } else {
                user_agent_bytes
            },
        );
        metadata_suffix.extend_from_slice(b" latency_ms=");

        Self {
            remote_prefix,
            method: request.method().clone(),
            uri,
            version: request.version(),
            referer: referer.cloned(),
            user_agent: user_agent.cloned(),
            request_suffix: request_suffix.into(),
            metadata_suffix: metadata_suffix.into(),
        }
    }
}
