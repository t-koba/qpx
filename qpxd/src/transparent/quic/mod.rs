use crate::http3::capsule::decode_quic_varint;
use crate::tls::{TlsClientHelloInfo, extract_client_hello_info_from_handshake_with_fingerprints};
use bytes::BytesMut;
use rustls::CipherSuite;
use rustls::Side;
use rustls::quic::{Keys, Version};

const QUIC_V1: u32 = 0x0000_0001;

#[derive(Debug, Clone, Copy)]
struct ProtectedInitialHeader<'a> {
    version: Version,
    destination_cid: &'a [u8],
    packet_number_offset: usize,
    payload_len: usize,
}

pub(crate) fn looks_like_quic_initial(packet: &[u8]) -> bool {
    parse_protected_initial_header(packet).is_some()
}

#[cfg(test)]
pub(crate) fn extract_quic_client_hello_info(packet: &[u8]) -> Option<TlsClientHelloInfo> {
    extract_quic_client_hello_info_with_fingerprints(packet, true)
}

pub(crate) fn extract_quic_client_hello_info_with_fingerprints(
    packet: &[u8],
    include_fingerprints: bool,
) -> Option<TlsClientHelloInfo> {
    let protected = parse_protected_initial_header(packet)?;
    let suite = initial_suite()?;
    let quic = suite.quic?;
    let keys = Keys::initial(
        protected.version,
        suite,
        quic,
        protected.destination_cid,
        Side::Server,
    );

    let sample_len = keys.remote.header.sample_len();
    let sample_start = protected.packet_number_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(sample_len)?;
    let sample = packet.get(sample_start..sample_end)?;

    let mut first = *packet.first()?;
    let mut packet_number = [0u8; 4];
    packet_number.copy_from_slice(
        packet.get(protected.packet_number_offset..protected.packet_number_offset + 4)?,
    );
    keys.remote
        .header
        .decrypt_in_place(sample, &mut first, &mut packet_number)
        .ok()?;

    let packet_number_len = 1usize + usize::from(first & 0x03);
    if protected.payload_len < packet_number_len {
        return None;
    }

    let packet_end = protected
        .packet_number_offset
        .checked_add(protected.payload_len)?;
    let header_len = protected
        .packet_number_offset
        .checked_add(packet_number_len)?;
    if header_len > packet_end || packet_end > packet.len() {
        return None;
    }

    let mut ciphertext = packet[header_len..packet_end].to_vec();
    let mut header = packet[..header_len].to_vec();
    header[0] = first;
    header[protected.packet_number_offset..header_len]
        .copy_from_slice(&packet_number[..packet_number_len]);
    let decrypted = keys
        .remote
        .packet
        .decrypt_in_place(
            decode_packet_number(&packet_number[..packet_number_len]),
            header.as_slice(),
            ciphertext.as_mut_slice(),
        )
        .ok()?;
    let crypto = collect_crypto_payload(decrypted)?;
    extract_client_hello_info_from_handshake_with_fingerprints(
        crypto.as_ref(),
        include_fingerprints,
    )
}

fn parse_protected_initial_header(packet: &[u8]) -> Option<ProtectedInitialHeader<'_>> {
    let first = *packet.first()?;
    if (first & 0x80) == 0 || (first & 0x40) == 0 {
        return None;
    }
    if ((first >> 4) & 0x03) != 0 {
        return None;
    }

    // QUIC v2 Initials use packet type bits 0b01, which the Initial-only
    // check above already rejects; only version 1 is parsed here.
    let version = match u32::from_be_bytes(packet.get(1..5)?.try_into().ok()?) {
        QUIC_V1 => Version::V1,
        _ => return None,
    };

    let mut cursor = 5usize;
    let dcid_len = usize::from(*packet.get(cursor)?);
    cursor = cursor.checked_add(1)?;
    let destination_cid = packet.get(cursor..cursor.checked_add(dcid_len)?)?;
    cursor = cursor.checked_add(dcid_len)?;

    let scid_len = usize::from(*packet.get(cursor)?);
    cursor = cursor.checked_add(1)?;
    cursor = cursor.checked_add(scid_len)?;
    if cursor > packet.len() {
        return None;
    }

    let (token_len, token_len_len) = decode_quic_varint(packet.get(cursor..)?)?;
    cursor = cursor.checked_add(token_len_len)?;
    cursor = cursor.checked_add(usize::try_from(token_len).ok()?)?;
    if cursor > packet.len() {
        return None;
    }

    let (payload_len, payload_len_len) = decode_quic_varint(packet.get(cursor..)?)?;
    cursor = cursor.checked_add(payload_len_len)?;
    if cursor.checked_add(4)? > packet.len() {
        return None;
    }

    Some(ProtectedInitialHeader {
        version,
        destination_cid,
        packet_number_offset: cursor,
        payload_len: usize::try_from(payload_len).ok()?,
    })
}

fn initial_suite() -> Option<&'static rustls::Tls13CipherSuite> {
    rustls::crypto::aws_lc_rs::default_provider()
        .cipher_suites
        .iter()
        .find_map(|suite| match (suite.suite(), suite.tls13()) {
            (CipherSuite::TLS13_AES_128_GCM_SHA256, Some(tls13)) if tls13.quic.is_some() => {
                Some(tls13)
            }
            _ => None,
        })
}

fn decode_packet_number(buf: &[u8]) -> u64 {
    buf.iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte))
}

fn collect_crypto_payload(payload: &[u8]) -> Option<BytesMut> {
    let mut cursor = 0usize;
    let mut crypto = BytesMut::new();

    while cursor < payload.len() {
        let (frame_type, ty_len) = decode_quic_varint(payload.get(cursor..)?)?;
        cursor = cursor.checked_add(ty_len)?;

        match frame_type {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                cursor = skip_ack_frame(payload, cursor, frame_type == 0x03)?;
            }
            0x06 => {
                let (offset, offset_len) = decode_quic_varint(payload.get(cursor..)?)?;
                cursor = cursor.checked_add(offset_len)?;
                let (len, len_len) = decode_quic_varint(payload.get(cursor..)?)?;
                cursor = cursor.checked_add(len_len)?;
                let len = usize::try_from(len).ok()?;
                let end = cursor.checked_add(len)?;
                let chunk = payload.get(cursor..end)?;
                append_crypto_chunk(&mut crypto, usize::try_from(offset).ok()?, chunk);
                cursor = end;
            }
            _ => break,
        }
    }

    (!crypto.is_empty()).then_some(crypto)
}

fn append_crypto_chunk(out: &mut BytesMut, offset: usize, chunk: &[u8]) {
    if offset > out.len() {
        return;
    }
    let needed = offset.saturating_add(chunk.len());
    if needed > out.len() {
        out.resize(needed, 0);
    }
    out[offset..offset + chunk.len()].copy_from_slice(chunk);
}

fn skip_ack_frame(payload: &[u8], mut cursor: usize, ecn: bool) -> Option<usize> {
    let (_, len) = decode_quic_varint(payload.get(cursor..)?)?;
    cursor = cursor.checked_add(len)?;
    let (_, len) = decode_quic_varint(payload.get(cursor..)?)?;
    cursor = cursor.checked_add(len)?;
    let (range_count, len) = decode_quic_varint(payload.get(cursor..)?)?;
    cursor = cursor.checked_add(len)?;
    let (_, len) = decode_quic_varint(payload.get(cursor..)?)?;
    cursor = cursor.checked_add(len)?;
    for _ in 0..range_count {
        let (_, len) = decode_quic_varint(payload.get(cursor..)?)?;
        cursor = cursor.checked_add(len)?;
        let (_, len) = decode_quic_varint(payload.get(cursor..)?)?;
        cursor = cursor.checked_add(len)?;
    }
    if ecn {
        for _ in 0..3 {
            let (_, len) = decode_quic_varint(payload.get(cursor..)?)?;
            cursor = cursor.checked_add(len)?;
        }
    }
    Some(cursor)
}

#[cfg(test)]
mod tests;
