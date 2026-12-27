//! RFC 9440 Client-Cert and Client-Cert-Chain request fields.
//!
//! The module deliberately keeps certificate forwarding opt-in.  Callers must
//! use [`ClientCertPolicy::enabled`] (or construct an equivalent policy) before
//! a peer certificate can be copied into an origin request.  Regardless of the
//! policy state, untrusted occurrences of the two fields are removed before a
//! request is forwarded.

use crate::structured_fields::{ItemSerializer, ListSerializer};
use http::{HeaderName, HeaderValue};
use qpx_core::http_message::{Headers, OrdinaryHeaderName};
use thiserror::Error;
use x509_parser::prelude::{FromDer, X509Certificate};

/// RFC 9440 end-entity client certificate field.
pub static CLIENT_CERT: HeaderName = HeaderName::from_static("client-cert");

/// RFC 9440 client certificate chain field.
pub static CLIENT_CERT_CHAIN: HeaderName = HeaderName::from_static("client-cert-chain");

const CLIENT_CERT_NAME: OrdinaryHeaderName = OrdinaryHeaderName::from_static("client-cert");
const CLIENT_CERT_CHAIN_NAME: OrdinaryHeaderName =
    OrdinaryHeaderName::from_static("client-cert-chain");

/// Default maximum size of one DER certificate before Structured Fields encoding.
pub const DEFAULT_MAX_CERTIFICATE_BYTES: usize = 64 * 1024;

/// Default maximum number of certificates in the forwarded validation chain.
pub const DEFAULT_MAX_CHAIN_CERTIFICATES: usize = 16;

/// Default maximum size of either encoded RFC 9440 field value.
pub const DEFAULT_MAX_FIELD_BYTES: usize = 128 * 1024;

/// Default maximum combined size of encoded RFC 9440 field values.
pub const DEFAULT_MAX_TOTAL_FIELD_BYTES: usize = 256 * 1024;

/// Limits applied before and after encoding RFC 9440 certificate fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientCertLimits {
    /// Maximum DER size of each certificate.
    pub max_certificate_bytes: usize,
    /// Maximum number of certificates in `Client-Cert-Chain`.
    pub max_chain_certificates: usize,
    /// Maximum encoded size of either individual field value.
    pub max_field_bytes: usize,
    /// Maximum combined encoded size of `Client-Cert` and `Client-Cert-Chain`.
    pub max_total_field_bytes: usize,
}

impl Default for ClientCertLimits {
    fn default() -> Self {
        Self {
            max_certificate_bytes: DEFAULT_MAX_CERTIFICATE_BYTES,
            max_chain_certificates: DEFAULT_MAX_CHAIN_CERTIFICATES,
            max_field_bytes: DEFAULT_MAX_FIELD_BYTES,
            max_total_field_bytes: DEFAULT_MAX_TOTAL_FIELD_BYTES,
        }
    }
}

impl ClientCertLimits {
    /// Construct explicit certificate forwarding limits.
    #[must_use]
    pub const fn new(
        max_certificate_bytes: usize,
        max_chain_certificates: usize,
        max_field_bytes: usize,
        max_total_field_bytes: usize,
    ) -> Self {
        Self {
            max_certificate_bytes,
            max_chain_certificates,
            max_field_bytes,
            max_total_field_bytes,
        }
    }

    fn validate(self) -> Result<Self, ClientCertError> {
        if self.max_certificate_bytes == 0
            || self.max_chain_certificates == 0
            || self.max_field_bytes == 0
            || self.max_total_field_bytes == 0
        {
            return Err(ClientCertError::InvalidLimits);
        }
        Ok(self)
    }
}

/// Errors raised while forwarding RFC 9440 fields.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ClientCertError {
    #[error("a client certificate is required")]
    /// No certificate was supplied where `Client-Cert` forwarding required one.
    MissingCertificate,
    #[error("certificate is not a valid DER-encoded X.509 certificate")]
    /// Certificate bytes are not a valid DER-encoded X.509 certificate.
    InvalidCertificate,
    #[error("certificate exceeds the configured limit of {limit} bytes")]
    /// Certificate DER exceeds the configured size limit.
    CertificateTooLarge {
        /// Configured maximum DER size in bytes.
        limit: usize,
    },
    #[error("certificate chain exceeds the configured limit of {limit} certificates")]
    /// The chain contains more certificates than the limit allows.
    ChainTooLong {
        /// Configured maximum number of chain certificates.
        limit: usize,
    },
    #[error("{field} exceeds the configured limit of {limit} bytes")]
    /// An encoded RFC 9440 field exceeds its size limit.
    FieldTooLarge {
        /// Name of the RFC 9440 field.
        field: &'static str,
        /// Configured maximum encoded field size in bytes.
        limit: usize,
    },
    #[error("RFC 9440 fields exceed the configured total limit of {limit} bytes")]
    /// Combined encoded certificate fields exceed their total size limit.
    TotalFieldsTooLarge {
        /// Configured maximum combined size in bytes.
        limit: usize,
    },
    #[error("Client-Cert-Chain must not contain the end-entity certificate")]
    /// `Client-Cert-Chain` repeats the end-entity certificate.
    DuplicateEndEntity,
    #[error("incoming {field} must be removed or overwritten before forwarding")]
    /// An untrusted inbound RFC 9440 field was not removed or overwritten.
    InboundHeader {
        /// Name of the inbound field.
        field: &'static str,
    },
    #[error("RFC 9440 limits must be greater than zero")]
    /// One of the configured RFC 9440 limits is zero.
    InvalidLimits,
    #[error("RFC 9440 field cannot be represented as an HTTP field value")]
    /// Encoded field cannot be represented as an HTTP field value.
    InvalidHeaderValue,
}

/// A validated end-entity certificate and optional RFC 9440 validation chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertificate {
    /// DER-encoded end-entity certificate presented by the client.
    pub end_entity: Vec<u8>,
    /// DER-encoded intermediate and optional trust-anchor certificates.
    pub chain: Vec<Vec<u8>>,
}

impl ClientCertificate {
    /// Validate and own peer certificates in TLS order.
    pub fn from_peer_certificates(
        certificates: &[Vec<u8>],
        limits: &ClientCertLimits,
    ) -> Result<Option<Self>, ClientCertError> {
        let limits = (*limits).validate()?;
        let Some((end_entity, chain)) = certificates.split_first() else {
            return Ok(None);
        };
        validate_certificate(end_entity, limits)?;
        if chain.len() > limits.max_chain_certificates {
            return Err(ClientCertError::ChainTooLong {
                limit: limits.max_chain_certificates,
            });
        }
        let chain = chain
            .iter()
            .map(|certificate| {
                validate_certificate(certificate, limits)?;
                if certificate == end_entity {
                    return Err(ClientCertError::DuplicateEndEntity);
                }
                Ok(certificate.clone())
            })
            .collect::<Result<Vec<_>, ClientCertError>>()?;
        Ok(Some(Self {
            end_entity: end_entity.clone(),
            chain,
        }))
    }

    /// Validate and construct certificate material from owned DER values.
    pub fn new(
        end_entity: Vec<u8>,
        chain: Vec<Vec<u8>>,
        limits: &ClientCertLimits,
    ) -> Result<Self, ClientCertError> {
        let mut certificates = Vec::with_capacity(chain.len().saturating_add(1));
        certificates.push(end_entity);
        certificates.extend(chain);
        Self::from_peer_certificates(&certificates, limits)?
            .ok_or(ClientCertError::MissingCertificate)
    }
}

/// Encoded request fields ready to apply to an origin request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertificateHeaders {
    /// Serialized singleton `Client-Cert` value.
    pub client_cert: HeaderValue,
    /// Serialized `Client-Cert-Chain` list, when a chain is configured.
    pub client_cert_chain: Option<HeaderValue>,
}

impl ClientCertificateHeaders {
    /// Encode validated DER certificates using RFC 9651 Structured Fields.
    pub fn encode(
        end_entity: &[u8],
        chain: &[Vec<u8>],
        limits: &ClientCertLimits,
    ) -> Result<Self, ClientCertError> {
        let limits = (*limits).validate()?;
        validate_certificate(end_entity, limits)?;
        if chain.len() > limits.max_chain_certificates {
            return Err(ClientCertError::ChainTooLong {
                limit: limits.max_chain_certificates,
            });
        }
        for certificate in chain {
            validate_certificate(certificate, limits)?;
            if certificate == end_entity {
                return Err(ClientCertError::DuplicateEndEntity);
            }
        }

        let client_cert = encode_byte_sequence(end_entity, "Client-Cert", limits)?;
        let client_cert_chain = encode_chain(chain, limits)?;
        let total = client_cert
            .as_bytes()
            .len()
            .checked_add(client_cert_chain.as_ref().map_or(0, HeaderValue::len));
        if total.is_none_or(|size| size > limits.max_total_field_bytes) {
            return Err(ClientCertError::TotalFieldsTooLarge {
                limit: limits.max_total_field_bytes,
            });
        }
        Ok(Self {
            client_cert,
            client_cert_chain,
        })
    }

    /// Encode all certificates from a TLS peer certificate vector.
    pub fn from_peer_certificates(
        certificates: &[Vec<u8>],
        include_chain: bool,
        limits: &ClientCertLimits,
    ) -> Result<Option<Self>, ClientCertError> {
        (*limits).validate()?;
        let Some(end_entity) = certificates.first() else {
            return Ok(None);
        };
        let chain = if include_chain {
            certificates.get(1..).unwrap_or_default()
        } else {
            &[]
        };
        Self::encode(end_entity, chain, limits).map(Some)
    }

    /// Apply the prepared fields after removing all previous occurrences.
    pub fn apply_to(&self, headers: &mut Headers) {
        headers.remove(&CLIENT_CERT_NAME);
        headers.remove(&CLIENT_CERT_CHAIN_NAME);
        headers.insert(CLIENT_CERT_NAME, self.client_cert.clone());
        if let Some(value) = self.client_cert_chain.as_ref() {
            headers.insert(CLIENT_CERT_CHAIN_NAME, value.clone());
        }
    }
}

/// Explicit send-side policy for RFC 9440 fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientCertPolicy {
    /// Whether a negotiated peer certificate may be forwarded.
    pub enabled: bool,
    /// Whether certificates after the end entity are forwarded.
    pub include_chain: bool,
    /// Reject untrusted inbound RFC 9440 fields instead of sanitizing them.
    pub reject_inbound: bool,
    /// Certificate and header size limits.
    pub limits: ClientCertLimits,
}

impl Default for ClientCertPolicy {
    fn default() -> Self {
        Self::disabled()
    }
}

impl ClientCertPolicy {
    /// A safe default: remove untrusted fields and emit nothing.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            include_chain: false,
            reject_inbound: false,
            limits: ClientCertLimits::new(
                DEFAULT_MAX_CERTIFICATE_BYTES,
                DEFAULT_MAX_CHAIN_CERTIFICATES,
                DEFAULT_MAX_FIELD_BYTES,
                DEFAULT_MAX_TOTAL_FIELD_BYTES,
            ),
        }
    }

    /// Explicit opt-in policy for forwarding the end-entity certificate.
    #[must_use]
    pub const fn enabled() -> Self {
        Self {
            enabled: true,
            include_chain: false,
            reject_inbound: true,
            limits: ClientCertLimits::new(
                DEFAULT_MAX_CERTIFICATE_BYTES,
                DEFAULT_MAX_CHAIN_CERTIFICATES,
                DEFAULT_MAX_FIELD_BYTES,
                DEFAULT_MAX_TOTAL_FIELD_BYTES,
            ),
        }
    }

    /// Return an opt-in policy that also forwards the validation chain.
    #[must_use]
    pub const fn with_chain() -> Self {
        Self {
            enabled: true,
            include_chain: true,
            reject_inbound: true,
            limits: ClientCertLimits::new(
                DEFAULT_MAX_CERTIFICATE_BYTES,
                DEFAULT_MAX_CHAIN_CERTIFICATES,
                DEFAULT_MAX_FIELD_BYTES,
                DEFAULT_MAX_TOTAL_FIELD_BYTES,
            ),
        }
    }

    /// Sanitize and, when enabled, add RFC 9440 fields to an origin request.
    pub fn apply(
        &self,
        headers: &mut Headers,
        peer_certificates: Option<&[Vec<u8>]>,
    ) -> Result<(), ClientCertError> {
        self.limits.validate()?;
        if self.reject_inbound {
            if headers.contains_key(&CLIENT_CERT_NAME) {
                return Err(ClientCertError::InboundHeader {
                    field: "Client-Cert",
                });
            }
            if headers.contains_key(&CLIENT_CERT_CHAIN_NAME) {
                return Err(ClientCertError::InboundHeader {
                    field: "Client-Cert-Chain",
                });
            }
        }

        let prepared = if self.enabled {
            peer_certificates
                .map(|certificates| {
                    ClientCertificateHeaders::from_peer_certificates(
                        certificates,
                        self.include_chain,
                        &self.limits,
                    )
                })
                .transpose()?
                .flatten()
        } else {
            None
        };

        headers.remove(&CLIENT_CERT_NAME);
        headers.remove(&CLIENT_CERT_CHAIN_NAME);
        if let Some(prepared) = prepared {
            prepared.apply_to(headers);
        }
        Ok(())
    }
}

fn encode_byte_sequence(
    certificate: &[u8],
    field: &'static str,
    limits: ClientCertLimits,
) -> Result<HeaderValue, ClientCertError> {
    let encoded_len = byte_sequence_length(certificate.len())?;
    if encoded_len > limits.max_field_bytes {
        return Err(ClientCertError::FieldTooLarge {
            field,
            limit: limits.max_field_bytes,
        });
    }
    let value = ItemSerializer::new().bare_item(certificate).finish();
    if value.len() != encoded_len {
        return Err(ClientCertError::InvalidHeaderValue);
    }
    HeaderValue::from_str(&value).map_err(|_| ClientCertError::InvalidHeaderValue)
}

fn encode_chain(
    chain: &[Vec<u8>],
    limits: ClientCertLimits,
) -> Result<Option<HeaderValue>, ClientCertError> {
    if chain.is_empty() {
        return Ok(None);
    }
    let mut encoded_len = 0usize;
    for certificate in chain {
        encoded_len = encoded_len
            .checked_add(byte_sequence_length(certificate.len())?)
            .and_then(|size| size.checked_add(2))
            .ok_or(ClientCertError::FieldTooLarge {
                field: "Client-Cert-Chain",
                limit: limits.max_field_bytes,
            })?;
    }
    encoded_len = encoded_len.saturating_sub(2);
    if encoded_len > limits.max_field_bytes {
        return Err(ClientCertError::FieldTooLarge {
            field: "Client-Cert-Chain",
            limit: limits.max_field_bytes,
        });
    }
    let mut serializer = ListSerializer::new();
    for certificate in chain {
        let _ = serializer.bare_item(certificate.as_slice()).finish();
    }
    let value = serializer
        .finish()
        .ok_or(ClientCertError::InvalidHeaderValue)?;
    if value.len() != encoded_len {
        return Err(ClientCertError::InvalidHeaderValue);
    }
    HeaderValue::from_str(&value)
        .map(Some)
        .map_err(|_| ClientCertError::InvalidHeaderValue)
}

fn byte_sequence_length(length: usize) -> Result<usize, ClientCertError> {
    length
        .checked_add(2)
        .and_then(|length| length.checked_div(3))
        .and_then(|groups| groups.checked_mul(4))
        .and_then(|encoded| encoded.checked_add(2))
        .ok_or(ClientCertError::InvalidHeaderValue)
}

fn validate_certificate(
    certificate: &[u8],
    limits: ClientCertLimits,
) -> Result<(), ClientCertError> {
    if certificate.is_empty() {
        return Err(ClientCertError::InvalidCertificate);
    }
    if certificate.len() > limits.max_certificate_bytes {
        return Err(ClientCertError::CertificateTooLarge {
            limit: limits.max_certificate_bytes,
        });
    }
    let (remaining, _) =
        X509Certificate::from_der(certificate).map_err(|_| ClientCertError::InvalidCertificate)?;
    if !remaining.is_empty() {
        return Err(ClientCertError::InvalidCertificate);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
