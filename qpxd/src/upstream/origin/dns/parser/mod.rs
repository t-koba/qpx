use anyhow::{Result, anyhow};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{DNS_CLASS_IN, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_HTTPS, DNS_TYPE_SRV};

#[derive(Debug, Clone)]
pub(super) struct DnsARecord {
    pub(super) addr: IpAddr,
    pub(super) ttl_secs: u32,
}

#[derive(Debug, Clone)]
pub(super) struct DnsSrvRecord {
    pub(super) priority: u16,
    pub(super) weight: u16,
    pub(super) port: u16,
    pub(super) target: String,
    pub(super) ttl_secs: u32,
}

#[derive(Debug, Clone)]
pub(super) struct DnsHttpsRecord {
    pub(super) owner_name: String,
    pub(super) priority: u16,
    pub(super) target: Option<String>,
    pub(super) alpn: Vec<Vec<u8>>,
    pub(super) port: Option<u16>,
    pub(super) ipv4_hints: Vec<Ipv4Addr>,
    pub(super) ipv6_hints: Vec<Ipv6Addr>,
    pub(super) mandatory: Vec<u16>,
    pub(super) svc_param_keys: HashSet<u16>,
    pub(super) ttl_secs: u32,
}

#[cfg(test)]
pub(in crate::upstream::origin) fn dns_response_matches_query(
    response: &[u8],
    expected_id: u16,
    expected_name: &str,
    expected_qtype: u16,
) -> Result<bool> {
    Ok(matches!(
        dns_response_query_status(response, expected_id, expected_name, expected_qtype)?,
        DnsResponseStatus::Success
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DnsResponseStatus {
    Mismatch,
    Success,
    ErrorRcode(u8),
}

pub(super) fn dns_response_query_status(
    response: &[u8],
    expected_id: u16,
    expected_name: &str,
    expected_qtype: u16,
) -> Result<DnsResponseStatus> {
    if response.len() < 12 {
        return Ok(DnsResponseStatus::Mismatch);
    }
    let id = u16::from_be_bytes([response[0], response[1]]);
    if id != expected_id {
        return Ok(DnsResponseStatus::Mismatch);
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    if flags & 0x8000 == 0 || flags & 0x0200 != 0 || flags & 0x7800 != 0 {
        return Ok(DnsResponseStatus::Mismatch);
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]);
    if qdcount != 1 {
        return Ok(DnsResponseStatus::Mismatch);
    }
    let (question_name, next) = parse_dns_name(response, 12)?;
    if next + 4 > response.len() {
        return Ok(DnsResponseStatus::Mismatch);
    }
    let qtype = u16::from_be_bytes([response[next], response[next + 1]]);
    let qclass = u16::from_be_bytes([response[next + 2], response[next + 3]]);
    if normalize_dns_name(question_name.as_str()) != normalize_dns_name(expected_name)
        || qtype != expected_qtype
        || qclass != DNS_CLASS_IN
    {
        return Ok(DnsResponseStatus::Mismatch);
    }
    let rcode = (flags & 0x000f) as u8;
    match rcode {
        0 | 3 => Ok(DnsResponseStatus::Success),
        other => Ok(DnsResponseStatus::ErrorRcode(other)),
    }
}

pub(super) fn dns_response_is_truncated_match(
    response: &[u8],
    expected_id: u16,
    expected_name: &str,
    expected_qtype: u16,
) -> Result<bool> {
    if response.len() < 12 {
        return Ok(false);
    }
    let id = u16::from_be_bytes([response[0], response[1]]);
    if id != expected_id {
        return Ok(false);
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    if flags & 0x8000 == 0 || flags & 0x0200 == 0 || flags & 0x7800 != 0 {
        return Ok(false);
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]);
    if qdcount != 1 {
        return Ok(false);
    }
    let (question_name, next) = parse_dns_name(response, 12)?;
    if next + 4 > response.len() {
        return Ok(false);
    }
    let qtype = u16::from_be_bytes([response[next], response[next + 1]]);
    let qclass = u16::from_be_bytes([response[next + 2], response[next + 3]]);
    Ok(
        normalize_dns_name(question_name.as_str()) == normalize_dns_name(expected_name)
            && qtype == expected_qtype
            && qclass == DNS_CLASS_IN,
    )
}

pub(super) fn normalize_dns_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

pub(super) fn parse_address_records(response: &[u8], qtype: u16) -> Result<Vec<DnsARecord>> {
    let answers = parse_answer_records(response, qtype)?;
    let mut records = Vec::new();
    for answer in answers {
        match qtype {
            DNS_TYPE_A if answer.rdata.len() == 4 => records.push(DnsARecord {
                addr: IpAddr::V4(Ipv4Addr::new(
                    answer.rdata[0],
                    answer.rdata[1],
                    answer.rdata[2],
                    answer.rdata[3],
                )),
                ttl_secs: answer.ttl,
            }),
            DNS_TYPE_AAAA if answer.rdata.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(answer.rdata);
                records.push(DnsARecord {
                    addr: IpAddr::V6(Ipv6Addr::from(octets)),
                    ttl_secs: answer.ttl,
                });
            }
            _ => {}
        }
    }
    Ok(records)
}

pub(super) fn parse_srv_records(response: &[u8]) -> Result<Vec<DnsSrvRecord>> {
    let answers = parse_answer_records(response, DNS_TYPE_SRV)?;
    let mut records = Vec::new();
    for answer in answers {
        if answer.rdata.len() < 6 {
            continue;
        }
        let priority = u16::from_be_bytes([answer.rdata[0], answer.rdata[1]]);
        let weight = u16::from_be_bytes([answer.rdata[2], answer.rdata[3]]);
        let port = u16::from_be_bytes([answer.rdata[4], answer.rdata[5]]);
        let (target, _) = parse_dns_name(answer.rdata, 6)?;
        if target.is_empty() {
            continue;
        }
        records.push(DnsSrvRecord {
            priority,
            weight,
            port,
            target,
            ttl_secs: answer.ttl,
        });
    }
    Ok(records)
}

pub(super) fn parse_https_records(response: &[u8]) -> Result<Vec<DnsHttpsRecord>> {
    let answers = parse_answer_records(response, DNS_TYPE_HTTPS)?;
    let mut records = Vec::new();
    for answer in answers {
        if answer.rdata.len() < 3 {
            return Err(anyhow!("HTTPS DNS RDATA too short"));
        }
        let (priority, mut offset) = (
            u16::from_be_bytes([answer.rdata[0], answer.rdata[1]]),
            2usize,
        );
        let (target, next) = parse_dns_name(answer.rdata, offset)?;
        offset = next;
        let mut record = DnsHttpsRecord {
            owner_name: answer.owner_name,
            priority,
            target: (!target.is_empty()).then_some(target),
            alpn: Vec::new(),
            port: None,
            ipv4_hints: Vec::new(),
            ipv6_hints: Vec::new(),
            mandatory: Vec::new(),
            svc_param_keys: HashSet::new(),
            ttl_secs: answer.ttl,
        };
        // RFC 9460: AliasMode recipients must ignore any SvcParams present.
        let alias_mode = record.priority == 0;
        let mut last_key = None::<u16>;
        while offset + 4 <= answer.rdata.len() {
            let key = u16::from_be_bytes([answer.rdata[offset], answer.rdata[offset + 1]]);
            if last_key.is_some_and(|last| key <= last) {
                return Err(anyhow!("HTTPS DNS SvcParam keys not strictly increasing"));
            }
            last_key = Some(key);
            let len =
                u16::from_be_bytes([answer.rdata[offset + 2], answer.rdata[offset + 3]]) as usize;
            offset += 4;
            let end = offset + len;
            if end > answer.rdata.len() {
                return Err(anyhow!("HTTPS DNS SvcParam truncated"));
            }
            if !alias_mode {
                parse_https_svc_param(key, &answer.rdata[offset..end], &mut record)?;
            }
            offset = end;
        }
        if offset != answer.rdata.len() {
            return Err(anyhow!("HTTPS DNS SvcParam truncated"));
        }
        if record.mandatory.iter().any(|key| {
            *key == 0 || !is_supported_https_svc_param(*key) || !record.svc_param_keys.contains(key)
        }) {
            continue;
        }
        records.push(record);
    }
    Ok(records)
}

fn parse_https_svc_param(key: u16, value: &[u8], record: &mut DnsHttpsRecord) -> Result<()> {
    record.svc_param_keys.insert(key);
    match key {
        0 => {
            if value.is_empty() || !value.len().is_multiple_of(2) {
                return Err(anyhow!("HTTPS DNS mandatory SvcParam malformed"));
            }
            let keys = value
                .as_chunks::<2>()
                .0
                .iter()
                .map(|chunk| u16::from_be_bytes(*chunk))
                .collect::<Vec<_>>();
            if keys.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(anyhow!("HTTPS DNS mandatory keys not strictly increasing"));
            }
            record.mandatory.extend(keys);
        }
        1 => {
            if value.is_empty() {
                return Err(anyhow!("HTTPS DNS alpn value malformed"));
            }
            let mut offset = 0usize;
            while offset < value.len() {
                let len = value[offset] as usize;
                if len == 0 {
                    return Err(anyhow!("HTTPS DNS alpn id malformed"));
                }
                offset += 1;
                let end = offset + len;
                if end > value.len() {
                    return Err(anyhow!("HTTPS DNS alpn value truncated"));
                }
                record.alpn.push(value[offset..end].to_vec());
                offset = end;
            }
        }
        3 => {
            if value.len() != 2 {
                return Err(anyhow!("HTTPS DNS port SvcParam malformed"));
            }
            record.port = Some(u16::from_be_bytes([value[0], value[1]]));
        }
        4 => {
            if value.is_empty() || !value.len().is_multiple_of(4) {
                return Err(anyhow!("HTTPS DNS ipv4hints SvcParam malformed"));
            }
            for chunk in value.as_chunks::<4>().0 {
                record
                    .ipv4_hints
                    .push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
            }
        }
        6 => {
            if value.is_empty() || !value.len().is_multiple_of(16) {
                return Err(anyhow!("HTTPS DNS ipv6hints SvcParam malformed"));
            }
            for chunk in value.as_chunks::<16>().0 {
                record.ipv6_hints.push(Ipv6Addr::from(*chunk));
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_supported_https_svc_param(key: u16) -> bool {
    matches!(key, 0 | 1 | 3 | 4 | 6)
}

struct AnswerRecord<'a> {
    owner_name: String,
    ttl: u32,
    rdata: &'a [u8],
}

fn parse_answer_records(response: &[u8], requested: u16) -> Result<Vec<AnswerRecord<'_>>> {
    const CNAME: u16 = 5;
    if response.len() < 12 || response[4..6] != 1u16.to_be_bytes() {
        return Err(anyhow!("expected one DNS question"));
    }
    let ancount = u16::from_be_bytes([response[6], response[7]]);
    let (question, next) = parse_dns_name(response, 12)?;
    let mut offset = next + 4;
    if offset > response.len() {
        return Err(anyhow!("DNS question truncated"));
    }
    let mut aliases = HashMap::new();
    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (owner_name, next) = parse_dns_name(response, offset)?;
        if next + 10 > response.len() {
            return Err(anyhow!("DNS answer truncated"));
        }
        let qtype = u16::from_be_bytes([response[next], response[next + 1]]);
        let class = u16::from_be_bytes([response[next + 2], response[next + 3]]);
        let ttl = u32::from_be_bytes([
            response[next + 4],
            response[next + 5],
            response[next + 6],
            response[next + 7],
        ]);
        let rdlength = u16::from_be_bytes([response[next + 8], response[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlength;
        if rdata_end > response.len() {
            return Err(anyhow!("DNS answer rdata truncated"));
        }
        offset = rdata_end;
        if class != DNS_CLASS_IN {
            continue;
        }
        if qtype == CNAME {
            // Compression pointers are relative to the complete DNS message.
            let (target, end) = parse_dns_name(response, rdata_start)?;
            if end != rdata_end {
                return Err(anyhow!("invalid DNS CNAME length"));
            }
            let key = normalize_dns_name(&owner_name);
            let target = normalize_dns_name(&target);
            let (existing, lifetime) = aliases.entry(key).or_insert_with(|| (target.clone(), ttl));
            if *existing != target {
                return Err(anyhow!("conflicting DNS aliases"));
            }
            *lifetime = (*lifetime).min(ttl);
        } else if qtype == requested {
            answers.push(AnswerRecord {
                owner_name,
                ttl,
                rdata: &response[rdata_start..rdata_end],
            });
        }
    }
    // Only the queried owner or its canonical name can supply this RRset.
    let mut owner = normalize_dns_name(&question);
    let mut lifetime = u32::MAX;
    let mut remaining = aliases.len();
    while let Some((target, ttl)) = aliases.get(&owner) {
        remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| anyhow!("DNS CNAME loop"))?;
        owner.clone_from(target);
        lifetime = lifetime.min(*ttl);
    }
    answers.retain_mut(|record| {
        record.ttl = record.ttl.min(lifetime);
        record.owner_name.eq_ignore_ascii_case(&owner)
    });
    Ok(answers)
}

pub(in crate::upstream::origin) fn parse_dns_name(
    buf: &[u8],
    offset: usize,
) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = offset;
    let mut consumed = None::<usize>;
    let mut jumps = 0usize;

    loop {
        if pos >= buf.len() {
            return Err(anyhow!("DNS name out of bounds"));
        }
        let len = buf[pos];
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= buf.len() {
                return Err(anyhow!("DNS compression pointer truncated"));
            }
            let pointer = (((len as u16 & 0x3f) << 8) | buf[pos + 1] as u16) as usize;
            if consumed.is_none() {
                consumed = Some(pos + 2);
            }
            pos = pointer;
            jumps += 1;
            if jumps > 16 {
                return Err(anyhow!("DNS compression pointer loop"));
            }
            continue;
        }
        if len == 0 {
            let next = consumed.unwrap_or(pos + 1);
            return Ok((labels.join("."), next));
        }
        if len & 0xc0 != 0 {
            return Err(anyhow!("invalid DNS label length"));
        }
        let label_len = len as usize;
        let start = pos + 1;
        let end = start + label_len;
        if end > buf.len() {
            return Err(anyhow!("DNS label truncated"));
        }
        let label = std::str::from_utf8(&buf[start..end])?;
        if label.contains('.') {
            return Err(anyhow!("cannot represent embedded dot in DNS label"));
        }
        labels.push(label);
        pos = end;
    }
}

pub(in crate::upstream::origin) fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> Result<()> {
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 {
            return Err(anyhow!("DNS label too long"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

#[cfg(test)]
mod tests;
