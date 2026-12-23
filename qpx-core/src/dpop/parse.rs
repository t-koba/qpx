//! DPoP proof parsing and claim validation helpers.

use super::*;

pub(super) fn extract_dpop_header(headers: &Headers) -> Result<&str, DpopError> {
    let name = OrdinaryHeaderName::from_static(DPOP_HEADER);
    let mut values = headers.get_all(&name);
    let Some(value) = values.next() else {
        return Err(DpopError::MissingHeader);
    };
    if values.next().is_some() {
        return Err(DpopError::DuplicateHeader);
    }
    let value = value
        .to_str()
        .map_err(|_| DpopError::MalformedProof("header is not ASCII"))?;
    if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(DpopError::MalformedProof("header contains whitespace"));
    }
    Ok(value)
}

pub(super) fn parse_proof(
    token: &str,
    context: &DpopValidationContext<'_>,
    policy: DpopPolicy,
) -> Result<DpopProof, DpopError> {
    if token.len() > MAX_PROOF_BYTES {
        return Err(DpopError::ProofTooLarge);
    }
    let mut segments = token.split('.');
    let header_segment = segments
        .next()
        .ok_or(DpopError::MalformedProof("missing header"))?;
    let payload_segment = segments
        .next()
        .ok_or(DpopError::MalformedProof("missing payload"))?;
    let signature_segment = segments
        .next()
        .ok_or(DpopError::MalformedProof("missing signature"))?;
    if segments.next().is_some()
        || header_segment.is_empty()
        || payload_segment.is_empty()
        || signature_segment.is_empty()
    {
        return Err(DpopError::MalformedProof(
            "proof must contain exactly three segments",
        ));
    }

    let header_bytes = decode_base64url(header_segment)?;
    let payload_bytes = decode_base64url(payload_segment)?;
    let signature = decode_base64url(signature_segment)?;
    let header = parse_json_object(header_bytes.as_slice())?;
    let payload = parse_json_object(payload_bytes.as_slice())?;

    if header.contains_key("crit") {
        return Err(DpopError::MalformedProof(
            "unsupported JOSE critical header",
        ));
    }
    if header.contains_key("b64") {
        return Err(DpopError::MalformedProof(
            "JWS b64 extension is not supported",
        ));
    }

    let typ = header
        .get("typ")
        .and_then(Value::as_str)
        .ok_or(DpopError::InvalidType)?;
    if typ != "dpop+jwt" {
        return Err(DpopError::InvalidType);
    }
    let alg_value = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(DpopError::InvalidClaim("alg"))?;
    let algorithm = DpopAlgorithm::parse(alg_value)?;
    let jwk_value = header.get("jwk").ok_or(DpopError::InvalidClaim("jwk"))?;
    let jwk = parse_jwk(jwk_value)?;
    if !algorithm.matches_key(&jwk) {
        return Err(DpopError::AlgorithmKeyMismatch);
    }
    if let Some(jwk_alg) = jwk_value.get("alg")
        && jwk_alg.as_str() != Some(algorithm.as_str())
    {
        return Err(DpopError::AlgorithmKeyMismatch);
    }
    if let Some(expected) = algorithm.expected_signature_length()
        && signature.len() != expected
    {
        return Err(DpopError::MalformedProof("signature has an invalid length"));
    }
    if signature.is_empty() || signature.len() > 16 * 1024 {
        return Err(DpopError::MalformedProof("signature has an invalid length"));
    }

    let method = payload
        .get("htm")
        .and_then(Value::as_str)
        .ok_or(DpopError::InvalidClaim("htm"))?;
    if !crate::http_token::is_http_token(method) {
        return Err(DpopError::InvalidClaim("htm"));
    }
    if method != context.method {
        return Err(DpopError::MethodMismatch);
    }

    let claim_target = payload
        .get("htu")
        .and_then(Value::as_str)
        .ok_or(DpopError::InvalidClaim("htu"))?;
    let normalized_claim_target = normalize_htu(claim_target, false)?;
    let normalized_request_target = normalize_htu(context.request_uri, true)?;
    if normalized_claim_target != normalized_request_target {
        return Err(DpopError::TargetMismatch);
    }

    let iat = payload
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or(DpopError::InvalidClaim("iat"))?;
    validate_iat(iat, context.now, policy)?;

    let jti = bounded_string_claim(&payload, "jti", MAX_JTI_BYTES)?;
    let nonce = optional_bounded_string_claim(&payload, "nonce", MAX_NONCE_BYTES)?;
    match context.expected_nonce {
        Some(expected)
            if expected.is_empty()
                || expected.len() > MAX_NONCE_BYTES
                || expected.chars().any(char::is_control)
                || nonce.as_deref() != Some(expected) =>
        {
            return Err(DpopError::InvalidNonce);
        }
        _ => {}
    }

    let ath = optional_string_claim(&payload, "ath")?;
    if context.access_token.is_some() && context.expected_jkt.is_none() {
        return Err(DpopError::KeyBindingMismatch);
    }
    match (context.access_token, ath.as_deref()) {
        (Some(token), Some(actual)) => {
            let expected = access_token_hash(token)?;
            if !crate::constant_time::constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
                return Err(DpopError::AccessTokenMismatch);
            }
        }
        (Some(_), None) => return Err(DpopError::InvalidClaim("ath")),
        (None, Some(_)) => return Err(DpopError::UnexpectedAccessTokenHash),
        (None, None) => {}
    }

    let jkt = jwk.thumbprint();
    if let Some(expected) = context.expected_jkt {
        validate_thumbprint(expected)?;
        if !crate::constant_time::constant_time_eq(jkt.as_bytes(), expected.as_bytes()) {
            return Err(DpopError::KeyBindingMismatch);
        }
    }

    Ok(DpopProof {
        algorithm,
        jwk,
        htm: method.to_string(),
        htu: normalized_claim_target,
        iat,
        jti,
        ath,
        nonce,
        jkt,
        signing_input: format!("{header_segment}.{payload_segment}").into_bytes(),
        signature,
    })
}

pub(super) fn parse_jwk(value: &Value) -> Result<DpopJwk, DpopError> {
    let object = value
        .as_object()
        .ok_or(DpopError::InvalidJwk("must be an object"))?;
    let kty = object
        .get("kty")
        .and_then(Value::as_str)
        .ok_or(DpopError::InvalidJwk("kty is missing"))?;
    if object
        .get("use")
        .is_some_and(|value| value.as_str() != Some("sig"))
    {
        return Err(DpopError::InvalidJwk("use must be sig"));
    }
    if object.get("key_ops").is_some_and(|value| {
        value
            .as_array()
            .is_none_or(|ops| ops.is_empty() || ops.iter().any(|op| op.as_str() != Some("verify")))
    }) {
        return Err(DpopError::InvalidJwk("key_ops must contain only verify"));
    }
    if object
        .get("alg")
        .is_some_and(|value| value.as_str().is_none())
    {
        return Err(DpopError::InvalidJwk("alg must be a string"));
    }

    match kty {
        "EC" => {
            reject_private_jwk_members(object, &["d"])?;
            let crv = required_string(object, "crv", "EC crv")?;
            let width = match crv.as_str() {
                "P-256" => 32,
                "P-384" => 48,
                "P-521" => 66,
                _ => return Err(DpopError::InvalidJwk("unsupported EC curve")),
            };
            let x = required_b64_string(object, "x", "EC x")?;
            let y = required_b64_string(object, "y", "EC y")?;
            let x_bytes = decode_base64url(x.as_str())?;
            let y_bytes = decode_base64url(y.as_str())?;
            if x_bytes.len() != width || y_bytes.len() != width {
                return Err(DpopError::InvalidJwk("EC coordinate length is invalid"));
            }
            Ok(DpopJwk::Ec {
                crv: crv.to_string(),
                x,
                y,
                x_bytes,
                y_bytes,
            })
        }
        "RSA" => {
            reject_private_jwk_members(object, &["d", "p", "q", "dp", "dq", "qi", "oth"])?;
            let n = required_b64_string(object, "n", "RSA n")?;
            let e = required_b64_string(object, "e", "RSA e")?;
            let n_bytes = decode_base64url(n.as_str())?;
            let e_bytes = decode_base64url(e.as_str())?;
            if n_bytes.len() < 256
                || n_bytes.len() > 1024
                || n_bytes.first() == Some(&0)
                || e_bytes.is_empty()
                || e_bytes[0] & 1 == 0
            {
                return Err(DpopError::InvalidJwk("RSA modulus or exponent is invalid"));
            }
            if e_bytes.len() == 1 && e_bytes[0] < 3 {
                return Err(DpopError::InvalidJwk("RSA exponent is invalid"));
            }
            Ok(DpopJwk::Rsa {
                n,
                e,
                n_bytes,
                e_bytes,
            })
        }
        "OKP" => {
            reject_private_jwk_members(object, &["d"])?;
            let crv = required_string(object, "crv", "OKP crv")?;
            if crv != "Ed25519" {
                return Err(DpopError::InvalidJwk("unsupported OKP curve"));
            }
            let x = required_b64_string(object, "x", "OKP x")?;
            let x_bytes = decode_base64url(x.as_str())?;
            if x_bytes.len() != 32 {
                return Err(DpopError::InvalidJwk(
                    "Ed25519 public key length is invalid",
                ));
            }
            Ok(DpopJwk::Okp {
                crv: crv.to_string(),
                x,
                x_bytes,
            })
        }
        _ => Err(DpopError::InvalidJwk("unsupported kty")),
    }
}

pub(super) fn reject_private_jwk_members(
    object: &Map<String, Value>,
    private_members: &[&str],
) -> Result<(), DpopError> {
    if private_members
        .iter()
        .any(|member| object.contains_key(*member))
    {
        return Err(DpopError::InvalidJwk("private key material is forbidden"));
    }
    Ok(())
}

pub(super) fn required_string(
    object: &Map<String, Value>,
    name: &'static str,
    label: &'static str,
) -> Result<String, DpopError> {
    object
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or(DpopError::InvalidJwk(label))
}

pub(super) fn required_b64_string(
    object: &Map<String, Value>,
    name: &'static str,
    label: &'static str,
) -> Result<String, DpopError> {
    let value = required_string(object, name, label)?;
    decode_base64url(value.as_str())?;
    Ok(value)
}

pub(super) fn optional_string_claim(
    payload: &Map<String, Value>,
    name: &'static str,
) -> Result<Option<String>, DpopError> {
    let Some(value) = payload.get(name) else {
        return Ok(None);
    };
    let value = value.as_str().ok_or(DpopError::InvalidClaim(name))?;
    if value.is_empty() || value.len() > MAX_NONCE_BYTES || value.chars().any(char::is_control) {
        return Err(DpopError::InvalidClaim(name));
    }
    Ok(Some(value.to_string()))
}

pub(super) fn bounded_string_claim(
    payload: &Map<String, Value>,
    name: &'static str,
    max_bytes: usize,
) -> Result<String, DpopError> {
    let value = payload
        .get(name)
        .and_then(Value::as_str)
        .ok_or(DpopError::InvalidClaim(name))?;
    if value.is_empty() || value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(DpopError::InvalidClaim(name));
    }
    Ok(value.to_string())
}

pub(super) fn optional_bounded_string_claim(
    payload: &Map<String, Value>,
    name: &'static str,
    max_bytes: usize,
) -> Result<Option<String>, DpopError> {
    let Some(value) = payload.get(name) else {
        return Ok(None);
    };
    let value = value.as_str().ok_or(DpopError::InvalidClaim(name))?;
    if value.is_empty() || value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(DpopError::InvalidClaim(name));
    }
    Ok(Some(value.to_string()))
}

pub(super) fn validate_iat(iat: i64, now: i64, policy: DpopPolicy) -> Result<(), DpopError> {
    if policy.max_age_seconds == 0 {
        return Err(DpopError::InvalidPolicy(
            "max_age_seconds must be greater than zero",
        ));
    }
    let now = i128::from(now);
    let iat = i128::from(iat);
    let earliest = now - i128::from(policy.max_age_seconds) - i128::from(policy.clock_skew_seconds);
    let latest = now + i128::from(policy.clock_skew_seconds);
    if iat < earliest || iat > latest {
        return Err(DpopError::InvalidIssuedAt);
    }
    Ok(())
}

pub(super) fn normalize_htu(raw: &str, allow_query: bool) -> Result<String, DpopError> {
    let mut url = Url::parse(raw).map_err(|_| DpopError::TargetMismatch)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(DpopError::TargetMismatch);
    }
    if !allow_query && url.query().is_some() {
        return Err(DpopError::TargetMismatch);
    }
    url.set_query(None);
    url.set_fragment(None);
    if (url.scheme() == "http" && url.port() == Some(80))
        || (url.scheme() == "https" && url.port() == Some(443))
    {
        url.set_port(None).map_err(|_| DpopError::TargetMismatch)?;
    }
    if url.path().is_empty() {
        url.set_path("/");
    }
    Ok(url.to_string())
}

pub(super) fn validate_thumbprint(value: &str) -> Result<(), DpopError> {
    let decoded = decode_base64url(value)?;
    if decoded.len() != 32 {
        return Err(DpopError::InvalidClaim("cnf.jkt"));
    }
    Ok(())
}

pub(super) fn decode_base64url(value: &str) -> Result<Vec<u8>, DpopError> {
    if value.is_empty() || value.contains('=') || value.len() % 4 == 1 {
        return Err(DpopError::InvalidBase64);
    }
    let mut out = Vec::with_capacity((value.len() / 4) * 3 + 2);
    for chunk in value.as_bytes().chunks(4) {
        match chunk {
            [a, b, c, d] => {
                let n = (decode_base64url_char(*a)? << 18)
                    | (decode_base64url_char(*b)? << 12)
                    | (decode_base64url_char(*c)? << 6)
                    | decode_base64url_char(*d)?;
                out.push((n >> 16) as u8);
                out.push((n >> 8) as u8);
                out.push(n as u8);
            }
            [a, b, c] => {
                let a = decode_base64url_char(*a)?;
                let b = decode_base64url_char(*b)?;
                let c = decode_base64url_char(*c)?;
                if c & 0x03 != 0 {
                    return Err(DpopError::InvalidBase64);
                }
                let n = (a << 18) | (b << 12) | (c << 6);
                out.push((n >> 16) as u8);
                out.push((n >> 8) as u8);
            }
            [a, b] => {
                let a = decode_base64url_char(*a)?;
                let b = decode_base64url_char(*b)?;
                if b & 0x0f != 0 {
                    return Err(DpopError::InvalidBase64);
                }
                let n = (a << 18) | (b << 12);
                out.push((n >> 16) as u8);
            }
            _ => return Err(DpopError::InvalidBase64),
        }
    }
    Ok(out)
}

pub(super) fn decode_base64url_char(byte: u8) -> Result<u32, DpopError> {
    match byte {
        b'A'..=b'Z' => Ok(u32::from(byte - b'A')),
        b'a'..=b'z' => Ok(u32::from(byte - b'a') + 26),
        b'0'..=b'9' => Ok(u32::from(byte - b'0') + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(DpopError::InvalidBase64),
    }
}

pub(super) fn encode_base64url(value: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((value.len() * 4).div_ceil(3));
    let (chunks, remainder) = value.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        for shift in [18, 12, 6, 0] {
            out.push(TABLE[((n >> shift) & 0x3f) as usize] as char);
        }
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            for shift in [18, 12] {
                out.push(TABLE[((n >> shift) & 0x3f) as usize] as char);
            }
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            for shift in [18, 12, 6] {
                out.push(TABLE[((n >> shift) & 0x3f) as usize] as char);
            }
        }
        _ => {}
    }
    out
}

pub(super) fn parse_json_object(bytes: &[u8]) -> Result<Map<String, Value>, DpopError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = StrictValueSeed
        .deserialize(&mut deserializer)
        .map_err(|_| DpopError::MalformedProof("invalid JSON"))?;
    deserializer
        .end()
        .map_err(|_| DpopError::MalformedProof("trailing JSON data"))?;
    value
        .as_object()
        .cloned()
        .ok_or(DpopError::MalformedProof("JSON value must be an object"))
}

struct StrictValueSeed;

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor)
    }
}

struct StrictValueVisitor;

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(Number::from(value)))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(Number::from(value)))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Value::String(value.to_string()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        StrictValueSeed.deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(StrictValueSeed)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(A::Error::custom("duplicate JSON object member"));
            }
            let value = map.next_value_seed(StrictValueSeed)?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

pub(super) fn sha256(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}
