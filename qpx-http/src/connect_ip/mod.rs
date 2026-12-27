//! RFC 9484 CONNECT-IP capsule payload codecs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;

/// RFC 9484 `ADDRESS_ASSIGN` capsule type.
pub const ADDRESS_ASSIGN_CAPSULE: u64 = 0x01;
/// RFC 9484 `ADDRESS_REQUEST` capsule type.
pub const ADDRESS_REQUEST_CAPSULE: u64 = 0x02;
/// RFC 9484 `ROUTE_ADVERTISEMENT` capsule type.
pub const ROUTE_ADVERTISEMENT_CAPSULE: u64 = 0x03;

#[derive(Debug, Clone, PartialEq, Eq)]
/// One IP prefix record carried by an `ADDRESS_ASSIGN` or `ADDRESS_REQUEST` capsule.
pub struct IpPrefixRecord {
    /// Client-chosen request identifier; must be nonzero in `ADDRESS_REQUEST`.
    pub request_id: u64,
    /// Address of the prefix.
    pub address: IpAddr,
    /// Prefix length in bits (0..=32 for IPv4, 0..=128 for IPv6).
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// One IP route range carried by a `ROUTE_ADVERTISEMENT` capsule.
pub struct IpRouteRecord {
    /// First address in the range, inclusive.
    pub start: IpAddr,
    /// Last address in the range, inclusive.
    pub end: IpAddr,
    /// IP protocol number associated with the route.
    pub protocol: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
/// Reasons CONNECT-IP capsule payloads or IP packets are rejected.
pub enum ConnectIpCodecError {
    #[error("CONNECT-IP payload is truncated")]
    /// Payload ends before a complete record is present.
    Truncated,
    #[error("CONNECT-IP payload contains an invalid QUIC variable-length integer")]
    /// QUIC variable-length integer cannot be encoded or decoded.
    InvalidVarInt,
    #[error("CONNECT-IP address family is invalid or inconsistent")]
    /// Address family tag is neither 4 nor 6, or route endpoints mix families.
    InvalidAddressFamily,
    #[error("CONNECT-IP prefix length or host bits are invalid")]
    /// Prefix length exceeds the address width or host bits are nonzero.
    InvalidPrefix,
    #[error("CONNECT-IP ADDRESS_REQUEST must contain nonzero request identifiers")]
    /// `ADDRESS_REQUEST` is empty or carries request identifier 0.
    InvalidRequestId,
    #[error("CONNECT-IP route start exceeds route end")]
    /// Route start address is greater than its end address.
    InvalidRouteOrder,
    #[error("CONNECT-IP packet exceeds the configured MTU")]
    /// IP packet exceeds the configured MTU.
    MtuExceeded,
    #[error("CONNECT-IP packet has an invalid IP header or length")]
    /// Packet is not a well-formed IPv4/IPv6 packet or its length fields disagree.
    InvalidPacket,
    #[error("CONNECT-IP packet source or destination is outside the configured policy")]
    /// Addresses fall outside the configured CIDRs, or the policy limits are invalid.
    PolicyDenied,
}

#[derive(Debug, Clone)]
/// Source/destination CIDR and MTU policy checked against CONNECT-IP IP packets.
pub struct ConnectIpPacketPolicy {
    source_cidrs: Vec<cidr::IpCidr>,
    destination_cidrs: Vec<cidr::IpCidr>,
    mtu: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// IP packet fields extracted after policy validation.
pub struct ValidatedIpPacket {
    /// Packet source address.
    pub source: IpAddr,
    /// Packet destination address.
    pub destination: IpAddr,
    /// IP protocol number from the packet header.
    pub protocol: u8,
    /// Total packet length in bytes, verified against the header length fields.
    pub length: usize,
}

impl ConnectIpPacketPolicy {
    /// Creates a packet policy from source and destination CIDRs and an MTU.
    ///
    /// Rejects empty source or destination lists and an MTU below 1280 bytes
    /// with [`ConnectIpCodecError::PolicyDenied`].
    pub fn new(
        source_cidrs: Vec<cidr::IpCidr>,
        destination_cidrs: Vec<cidr::IpCidr>,
        mtu: usize,
    ) -> Result<Self, ConnectIpCodecError> {
        if source_cidrs.is_empty() || destination_cidrs.is_empty() || mtu < 1280 {
            return Err(ConnectIpCodecError::PolicyDenied);
        }
        Ok(Self {
            source_cidrs,
            destination_cidrs,
            mtu,
        })
    }

    /// Validates a raw IPv4 or IPv6 packet: rejects packets larger than the
    /// MTU, malformed headers or lengths, and source/destination addresses
    /// outside the configured CIDRs.
    pub fn validate(&self, packet: &[u8]) -> Result<ValidatedIpPacket, ConnectIpCodecError> {
        if packet.len() > self.mtu {
            return Err(ConnectIpCodecError::MtuExceeded);
        }
        let validated = parse_ip_packet(packet)?;
        if !self
            .source_cidrs
            .iter()
            .any(|cidr| cidr.contains(&validated.source))
            || !self
                .destination_cidrs
                .iter()
                .any(|cidr| cidr.contains(&validated.destination))
        {
            return Err(ConnectIpCodecError::PolicyDenied);
        }
        Ok(validated)
    }

    /// Whether an assigned prefix is allowed: `address` falls inside a
    /// configured source CIDR and `prefix_len` is at least as long as that
    /// CIDR's prefix length, with matching address family.
    pub fn allows_source_prefix(&self, address: IpAddr, prefix_len: u8) -> bool {
        self.source_cidrs.iter().any(|cidr| {
            cidr.contains(&address)
                && prefix_len >= cidr.network_length()
                && cidr.first_address().is_ipv4() == address.is_ipv4()
        })
    }

    /// Whether the inclusive range `start..=end` is fully covered by the
    /// configured destination CIDRs; mixed families and reversed ranges are
    /// rejected.
    pub fn allows_destination_range(&self, start: IpAddr, end: IpAddr) -> bool {
        let (start_v6, start) = address_ordinal(start);
        let (end_v6, end) = address_ordinal(end);
        if start_v6 != end_v6 || start > end {
            return false;
        }
        let mut cursor = start;
        loop {
            let covered_until = self
                .destination_cidrs
                .iter()
                .map(cidr_ordinal_bounds)
                .filter(|(v6, first, last)| *v6 == start_v6 && *first <= cursor && *last >= cursor)
                .map(|(_, _, last)| last)
                .max();
            match covered_until {
                Some(last) if last >= end => return true,
                Some(last) => cursor = last + 1,
                None => return false,
            }
        }
    }
}

fn address_ordinal(address: IpAddr) -> (bool, u128) {
    match address {
        IpAddr::V4(address) => (false, u32::from(address) as u128),
        IpAddr::V6(address) => (true, u128::from(address)),
    }
}

fn cidr_ordinal_bounds(cidr: &cidr::IpCidr) -> (bool, u128, u128) {
    let (is_v6, first) = address_ordinal(cidr.first_address());
    let bits = if is_v6 { 128 } else { 32 };
    let host_bits = bits - cidr.network_length().min(bits);
    let host_mask = if host_bits == 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    (is_v6, first, first | host_mask)
}

fn parse_ip_packet(packet: &[u8]) -> Result<ValidatedIpPacket, ConnectIpCodecError> {
    let version = packet.first().ok_or(ConnectIpCodecError::InvalidPacket)? >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return Err(ConnectIpCodecError::InvalidPacket);
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header_len < 20 || total_len < header_len || total_len != packet.len() {
                return Err(ConnectIpCodecError::InvalidPacket);
            }
            Ok(ValidatedIpPacket {
                source: IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                destination: IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                protocol: packet[9],
                length: total_len,
            })
        }
        6 => {
            if packet.len() < 40 {
                return Err(ConnectIpCodecError::InvalidPacket);
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let total_len = 40usize
                .checked_add(payload_len)
                .ok_or(ConnectIpCodecError::InvalidPacket)?;
            if total_len != packet.len() {
                return Err(ConnectIpCodecError::InvalidPacket);
            }
            Ok(ValidatedIpPacket {
                source: IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[8..24])
                        .map_err(|_| ConnectIpCodecError::InvalidPacket)?,
                )),
                destination: IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[24..40])
                        .map_err(|_| ConnectIpCodecError::InvalidPacket)?,
                )),
                protocol: packet[6],
                length: total_len,
            })
        }
        _ => Err(ConnectIpCodecError::InvalidPacket),
    }
}

/// Encodes prefix records as a CONNECT-IP capsule payload (varint request id,
/// address family, address bytes, prefix length).
///
/// Rejects prefix lengths beyond the address width and nonzero host bits.
pub fn encode_ip_prefix_records(
    records: &[IpPrefixRecord],
) -> Result<Vec<u8>, ConnectIpCodecError> {
    let mut out = Vec::new();
    for record in records {
        encode_varint(record.request_id, &mut out)?;
        let (version, bytes, width) = address_bytes(record.address);
        validate_prefix(&bytes, record.prefix_len, width)?;
        out.push(version);
        out.extend_from_slice(&bytes);
        out.push(record.prefix_len);
    }
    Ok(out)
}

/// Decodes every prefix record in a CONNECT-IP capsule payload.
///
/// Rejects truncation, unknown address families, invalid prefix lengths or
/// host bits, and (with `address_request`) request id 0 or an empty payload.
pub fn decode_ip_prefix_records(
    payload: &[u8],
    address_request: bool,
) -> Result<Vec<IpPrefixRecord>, ConnectIpCodecError> {
    let mut offset = 0;
    let mut records = Vec::new();
    while offset < payload.len() {
        let (request_id, consumed) = decode_varint(&payload[offset..])?;
        offset += consumed;
        if address_request && request_id == 0 {
            return Err(ConnectIpCodecError::InvalidRequestId);
        }
        let version = *payload.get(offset).ok_or(ConnectIpCodecError::Truncated)?;
        offset += 1;
        let len = match version {
            4 => 4,
            6 => 16,
            _ => return Err(ConnectIpCodecError::InvalidAddressFamily),
        };
        let bytes = payload
            .get(offset..offset + len)
            .ok_or(ConnectIpCodecError::Truncated)?;
        offset += len;
        let prefix_len = *payload.get(offset).ok_or(ConnectIpCodecError::Truncated)?;
        offset += 1;
        validate_prefix(bytes, prefix_len, (len * 8) as u8)?;
        records.push(IpPrefixRecord {
            request_id,
            address: decode_address(version, bytes),
            prefix_len,
        });
    }
    if address_request && records.is_empty() {
        return Err(ConnectIpCodecError::InvalidRequestId);
    }
    Ok(records)
}

/// Encodes route records as a `ROUTE_ADVERTISEMENT` payload.
///
/// Rejects reversed ranges with [`ConnectIpCodecError::InvalidRouteOrder`]
/// and endpoints that mix IPv4 and IPv6 with
/// [`ConnectIpCodecError::InvalidAddressFamily`].
pub fn encode_ip_routes(routes: &[IpRouteRecord]) -> Result<Vec<u8>, ConnectIpCodecError> {
    let mut out = Vec::new();
    for route in routes {
        match (route.start, route.end) {
            (IpAddr::V4(start), IpAddr::V4(end)) => {
                if u32::from(start) > u32::from(end) {
                    return Err(ConnectIpCodecError::InvalidRouteOrder);
                }
                out.push(4);
                out.extend_from_slice(&start.octets());
                out.extend_from_slice(&end.octets());
            }
            (IpAddr::V6(start), IpAddr::V6(end)) => {
                if u128::from(start) > u128::from(end) {
                    return Err(ConnectIpCodecError::InvalidRouteOrder);
                }
                out.push(6);
                out.extend_from_slice(&start.octets());
                out.extend_from_slice(&end.octets());
            }
            _ => return Err(ConnectIpCodecError::InvalidAddressFamily),
        }
        out.push(route.protocol);
    }
    Ok(out)
}

/// Decodes all route records in a `ROUTE_ADVERTISEMENT` payload.
///
/// Rejects truncation, unknown address families, and reversed ranges.
pub fn decode_ip_routes(payload: &[u8]) -> Result<Vec<IpRouteRecord>, ConnectIpCodecError> {
    let mut offset = 0;
    let mut routes = Vec::new();
    while offset < payload.len() {
        let version = payload[offset];
        offset += 1;
        let len = match version {
            4 => 4,
            6 => 16,
            _ => return Err(ConnectIpCodecError::InvalidAddressFamily),
        };
        let start = payload
            .get(offset..offset + len)
            .ok_or(ConnectIpCodecError::Truncated)?;
        offset += len;
        let end = payload
            .get(offset..offset + len)
            .ok_or(ConnectIpCodecError::Truncated)?;
        offset += len;
        let protocol = *payload.get(offset).ok_or(ConnectIpCodecError::Truncated)?;
        offset += 1;
        let route = IpRouteRecord {
            start: decode_address(version, start),
            end: decode_address(version, end),
            protocol,
        };
        encode_ip_routes(std::slice::from_ref(&route))?;
        routes.push(route);
    }
    Ok(routes)
}

fn address_bytes(address: IpAddr) -> (u8, Vec<u8>, u8) {
    match address {
        IpAddr::V4(address) => (4, address.octets().to_vec(), 32),
        IpAddr::V6(address) => (6, address.octets().to_vec(), 128),
    }
}

fn decode_address(version: u8, bytes: &[u8]) -> IpAddr {
    if version == 4 {
        IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    } else {
        IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes).expect("validated IPv6 length"),
        ))
    }
}

fn validate_prefix(bytes: &[u8], prefix_len: u8, width: u8) -> Result<(), ConnectIpCodecError> {
    if prefix_len > width {
        return Err(ConnectIpCodecError::InvalidPrefix);
    }
    let full = usize::from(prefix_len / 8);
    let partial = prefix_len % 8;
    if partial != 0 {
        let mask = (1_u8 << (8 - partial)) - 1;
        if bytes[full] & mask != 0 {
            return Err(ConnectIpCodecError::InvalidPrefix);
        }
    }
    if bytes[full + usize::from(partial != 0)..]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(ConnectIpCodecError::InvalidPrefix);
    }
    Ok(())
}

fn encode_varint(value: u64, out: &mut Vec<u8>) -> Result<(), ConnectIpCodecError> {
    let width = if value <= 63 {
        1
    } else if value <= 16_383 {
        2
    } else if value <= 1_073_741_823 {
        4
    } else if value <= 4_611_686_018_427_387_903 {
        8
    } else {
        return Err(ConnectIpCodecError::InvalidVarInt);
    };
    let tagged = value
        | match width {
            1 => 0,
            2 => 1 << 14,
            4 => 2 << 30,
            8 => 3 << 62,
            _ => unreachable!(),
        };
    out.extend_from_slice(&tagged.to_be_bytes()[8 - width..]);
    Ok(())
}

fn decode_varint(input: &[u8]) -> Result<(u64, usize), ConnectIpCodecError> {
    let first = *input.first().ok_or(ConnectIpCodecError::Truncated)?;
    let width = 1_usize << (first >> 6);
    let bytes = input.get(..width).ok_or(ConnectIpCodecError::Truncated)?;
    let mut value = u64::from(first & 0x3f);
    for byte in &bytes[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok((value, width))
}

#[cfg(test)]
mod tests;
