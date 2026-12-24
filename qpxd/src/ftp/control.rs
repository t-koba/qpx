use super::transfer::FtpDataTransfer;
use super::{MAX_FTP_CONTROL_LINE, MAX_FTP_DEADLINE, OperationTimedOut};
use anyhow::{Result, anyhow};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration as StdDuration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tracing::warn;

pub(super) async fn open_list_with_mode_fallback(
    addrs: &[SocketAddr],
    user: &str,
    pass: &str,
    path: Option<&str>,
    deadline: FtpDeadline,
) -> Result<FtpDataTransfer> {
    match open_transfer_once_passive(
        addrs,
        user,
        pass,
        list_command(path),
        "LIST",
        "LIST finalize",
        deadline,
    )
    .await
    {
        Ok(list) => Ok(list),
        Err(passive_err) => open_transfer_once_active(
            addrs,
            user,
            pass,
            list_command(path),
            "LIST",
            "LIST finalize",
            deadline,
        )
        .await
        .map_err(|active_err| {
            anyhow!(
                "FTP LIST failed in passive and active mode: passive={}, active={}",
                passive_err,
                active_err
            )
        }),
    }
}

#[derive(Clone, Copy)]
pub(super) struct FtpDeadline {
    expires_at: Instant,
}

impl FtpDeadline {
    pub(super) fn new(duration: StdDuration) -> Self {
        Self {
            expires_at: crate::runtime::std_deadline_after(duration.min(MAX_FTP_DEADLINE)),
        }
    }

    pub(super) fn remaining(self) -> Result<StdDuration> {
        self.expires_at
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| anyhow::Error::new(OperationTimedOut))
    }

    pub(super) async fn connect(self, addr: SocketAddr) -> Result<TcpStream> {
        timeout(self.remaining()?, TcpStream::connect(addr))
            .await
            .map_err(|_| anyhow::Error::new(OperationTimedOut))?
            .map_err(Into::into)
    }

    pub(super) async fn connect_staggered(self, addrs: &[SocketAddr]) -> Result<TcpStream> {
        let deadline = tokio::time::Instant::now() + self.remaining()?;
        crate::upstream::dial::connect_tcp_staggered(addrs.iter().copied(), Some(deadline))
            .await
            .map_err(|err| {
                if err.to_string().contains("timed out") {
                    anyhow::Error::new(OperationTimedOut)
                } else {
                    err
                }
            })
    }
}

pub(super) struct BasicFtpClient {
    reader: BufReader<TcpStream>,
    pub(super) deadline: FtpDeadline,
}

#[derive(Debug)]
pub(super) struct FtpReply {
    code: u16,
    lines: Vec<String>,
}

impl BasicFtpClient {
    pub(super) async fn connect(addrs: &[SocketAddr], deadline: FtpDeadline) -> Result<Self> {
        let stream = deadline.connect_staggered(addrs).await?;
        let mut client = Self {
            reader: BufReader::new(stream),
            deadline,
        };
        client.expect_reply(&[220], "connect").await?;
        Ok(client)
    }

    pub(super) async fn login(&mut self, user: &str, pass: &str) -> Result<()> {
        match self.command(format!("USER {user}")).await?.code {
            230 => Ok(()),
            331 => {
                self.expect_command(format!("PASS {pass}"), &[230], "PASS")
                    .await?;
                Ok(())
            }
            code => Err(anyhow!("FTP USER failed with status {code}")),
        }
    }

    pub(super) fn control_stream(&self) -> &TcpStream {
        self.reader.get_ref()
    }

    async fn command(&mut self, command: impl AsRef<str>) -> Result<FtpReply> {
        let command = command.as_ref();
        if command
            .as_bytes()
            .iter()
            .any(|b| matches!(b, b'\r' | b'\n'))
        {
            return Err(anyhow!("FTP command contains a line break"));
        }
        let stream = self.reader.get_mut();
        timeout(
            self.deadline.remaining()?,
            stream.write_all(command.as_bytes()),
        )
        .await
        .map_err(|_| anyhow::Error::new(OperationTimedOut))??;
        timeout(self.deadline.remaining()?, stream.write_all(b"\r\n"))
            .await
            .map_err(|_| anyhow::Error::new(OperationTimedOut))??;
        timeout(self.deadline.remaining()?, stream.flush())
            .await
            .map_err(|_| anyhow::Error::new(OperationTimedOut))??;
        self.read_reply().await
    }

    pub(super) async fn expect_command(
        &mut self,
        command: impl AsRef<str>,
        expected: &[u16],
        context: &str,
    ) -> Result<FtpReply> {
        let reply = self.command(command).await?;
        expect_ftp_reply(reply, expected, context)
    }

    pub(super) async fn expect_reply(
        &mut self,
        expected: &[u16],
        context: &str,
    ) -> Result<FtpReply> {
        let reply = self.read_reply().await?;
        expect_ftp_reply(reply, expected, context)
    }

    async fn read_reply(&mut self) -> Result<FtpReply> {
        const MAX_FTP_REPLY_LINES: usize = 64;
        const MAX_FTP_REPLY_BYTES: usize = 32 * 1024;

        let first = read_ftp_control_line(&mut self.reader, self.deadline).await?;
        let code = parse_ftp_status_code(&first)?;
        let mut total_bytes = first.len();
        let mut lines = vec![first.clone()];
        let bytes = first.as_bytes();
        if bytes.get(3) == Some(&b'-') {
            loop {
                if lines.len() >= MAX_FTP_REPLY_LINES {
                    return Err(anyhow!("FTP multiline reply exceeded line limit"));
                }
                let line = read_ftp_control_line(&mut self.reader, self.deadline).await?;
                total_bytes = total_bytes
                    .checked_add(line.len())
                    .ok_or_else(|| anyhow!("FTP multiline reply length overflow"))?;
                if total_bytes > MAX_FTP_REPLY_BYTES {
                    return Err(anyhow!("FTP multiline reply exceeded byte limit"));
                }
                let done = line.starts_with(&format!("{code:03} "));
                lines.push(line);
                if done {
                    break;
                }
            }
        }
        Ok(FtpReply { code, lines })
    }
}

pub(super) async fn read_ftp_control_line<R>(
    reader: &mut R,
    deadline: FtpDeadline,
) -> Result<String>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    loop {
        let chunk = timeout(deadline.remaining()?, reader.fill_buf())
            .await
            .map_err(|_| anyhow::Error::new(OperationTimedOut))??;
        if chunk.is_empty() && line.is_empty() {
            return Err(anyhow!("FTP control connection closed"));
        }
        if chunk.is_empty() {
            break;
        }
        let newline = chunk.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(chunk.len(), |index| index + 1);
        let next_len = line
            .len()
            .checked_add(take)
            .ok_or_else(|| anyhow!("FTP control line length overflow"))?;
        if next_len > MAX_FTP_CONTROL_LINE {
            return Err(anyhow!("FTP control line exceeded configured parser limit"));
        }
        line.extend_from_slice(&chunk[..take]);
        reader.consume(take);
        if newline.is_some() {
            break;
        }
    }
    while line.ends_with(b"\n") || line.ends_with(b"\r") {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

fn expect_ftp_reply(reply: FtpReply, expected: &[u16], context: &str) -> Result<FtpReply> {
    if expected.contains(&reply.code) {
        Ok(reply)
    } else {
        Err(anyhow!(
            "FTP {context} returned unexpected status {}",
            reply.code
        ))
    }
}

fn parse_ftp_status_code(line: &str) -> Result<u16> {
    let bytes = line.as_bytes();
    if bytes.len() < 4 || !bytes[..3].iter().all(u8::is_ascii_digit) {
        return Err(anyhow!("invalid FTP reply line"));
    }
    line[..3]
        .parse::<u16>()
        .map_err(|err| anyhow!("invalid FTP reply status: {err}"))
}

pub(crate) fn fuzz_parse_ftp_response_parser(bytes: &[u8]) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let mut lines = text.lines().map(str::to_string);
    let Some(first) = lines.next() else {
        return;
    };
    let Ok(code) = parse_ftp_status_code(first.as_str()) else {
        return;
    };
    let mut reply_lines = vec![first];
    for line in lines.take(64) {
        reply_lines.push(line);
    }
    let reply = FtpReply {
        code,
        lines: reply_lines,
    };
    let _ = parse_epsv_port(&reply);
    let _ = parse_pasv_addr(&reply);
    let _ = ensure_safe_ftp_path(Some(text));
}

pub(super) fn ensure_safe_ftp_path(path: Option<&str>) -> Result<()> {
    if let Some(path) = path
        && path.as_bytes().iter().any(|b| matches!(b, b'\r' | b'\n'))
    {
        return Err(anyhow!("FTP path contains a line break"));
    }
    Ok(())
}

pub(super) async fn open_transfer_once_passive(
    addrs: &[SocketAddr],
    user: &str,
    pass: &str,
    command: String,
    command_context: &'static str,
    finalize_context: &'static str,
    deadline: FtpDeadline,
) -> Result<FtpDataTransfer> {
    let mut client = BasicFtpClient::connect(addrs, deadline).await?;
    client.login(user, pass).await?;
    if matches!(command_context, "RETR" | "STOR") {
        client.expect_command("TYPE I", &[200], "TYPE I").await?;
    }
    let data_addr = passive_data_addr(&mut client).await?;
    let data = deadline.connect(data_addr).await?;
    client
        .expect_command(command, &[125, 150], command_context)
        .await?;
    Ok(FtpDataTransfer {
        client,
        data,
        finalize_context,
    })
}

pub(super) async fn open_transfer_once_active(
    addrs: &[SocketAddr],
    user: &str,
    pass: &str,
    command: String,
    command_context: &'static str,
    finalize_context: &'static str,
    deadline: FtpDeadline,
) -> Result<FtpDataTransfer> {
    let mut client = BasicFtpClient::connect(addrs, deadline).await?;
    client.login(user, pass).await?;
    if matches!(command_context, "RETR" | "STOR") {
        client.expect_command("TYPE I", &[200], "TYPE I").await?;
    }
    let listener = active_data_listener(client.control_stream()).await?;
    client
        .expect_command(port_command(listener.local_addr()?)?, &[200], "PORT")
        .await?;
    client
        .expect_command(command, &[125, 150], command_context)
        .await?;
    let expected_peer = client.control_stream().peer_addr()?.ip();
    let data = accept_active_data(listener, expected_peer, deadline).await?;
    Ok(FtpDataTransfer {
        client,
        data,
        finalize_context,
    })
}

fn list_command(path: Option<&str>) -> String {
    match path {
        Some(path) if !path.is_empty() => format!("LIST {path}"),
        _ => "LIST".to_string(),
    }
}

pub(super) async fn passive_data_addr(client: &mut BasicFtpClient) -> Result<SocketAddr> {
    if let Ok(reply) = client.expect_command("EPSV", &[229], "EPSV").await {
        let port = parse_epsv_port(&reply)?;
        let mut addr = client.control_stream().peer_addr()?;
        addr.set_port(port);
        return Ok(addr);
    }
    let reply = client.expect_command("PASV", &[227], "PASV").await?;
    let addr = parse_pasv_addr(&reply)?;
    let peer_ip = client.control_stream().peer_addr()?.ip();
    validate_pasv_data_endpoint(peer_ip, addr)?;
    Ok(addr)
}

pub(super) fn validate_pasv_data_endpoint(
    control_peer: std::net::IpAddr,
    data_addr: SocketAddr,
) -> Result<()> {
    if data_addr.ip() != control_peer {
        return Err(anyhow!(
            "refusing FTP PASV data endpoint {} because it differs from control peer {}",
            data_addr,
            control_peer
        ));
    }
    Ok(())
}

fn epsv_tuple_end(text: &str, start: usize) -> Result<usize> {
    // With a non-')' delimiter, the first ')' closes the tuple. A ')' delimiter
    // occupies all three leading delimiter positions, so its terminator is the
    // ')' after the port field; trailing reply text is not part of the tuple.
    if text.as_bytes().get(start + 1) != Some(&b')') {
        return text[start + 1..]
            .find(')')
            .map(|offset| start + 1 + offset)
            .ok_or_else(|| anyhow!("EPSV reply missing tuple terminator"));
    }
    let mut delimiters = 0;
    for (index, byte) in text.as_bytes().iter().enumerate().skip(start + 1) {
        if *byte != b')' {
            continue;
        }
        delimiters += 1;
        if delimiters == 3 {
            let port_start = index + 1;
            return text[port_start..]
                .find(')')
                .map(|offset| port_start + offset + 1)
                .ok_or_else(|| anyhow!("EPSV reply missing tuple terminator"));
        }
    }
    Err(anyhow!("EPSV reply missing tuple terminator"))
}

fn parse_epsv_port(reply: &FtpReply) -> Result<u16> {
    let text = reply.lines.join(" ");
    let start = text
        .find('(')
        .ok_or_else(|| anyhow!("EPSV reply missing tuple"))?;
    let end = epsv_tuple_end(&text, start)?;
    let tuple = &text[start + 1..end];
    let bytes = tuple.as_bytes();
    let delimiter = *bytes
        .first()
        .ok_or_else(|| anyhow!("EPSV reply missing delimiter"))?;
    if !delimiter.is_ascii_graphic() {
        return Err(anyhow!("EPSV reply delimiter is not printable ASCII"));
    }
    // RFC 2428 defines the tuple positionally: <d><af><d><addr><d><port><d>.
    // Splitting would lose a port that contains the delimiter when the server
    // picks a digit, so stop after the two field separators and take the final
    // delimiter as the port terminator.
    let mut separators = 0;
    let mut port_start = None;
    for (index, byte) in bytes.iter().enumerate().skip(1) {
        if *byte == delimiter {
            separators += 1;
            if separators == 2 {
                port_start = Some(index + 1);
                break;
            }
        }
    }
    let port_start =
        port_start.ok_or_else(|| anyhow!("EPSV reply has an invalid delimiter layout"))?;
    let port_end = bytes
        .len()
        .checked_sub(1)
        .filter(|end| *end >= port_start && bytes[*end] == delimiter)
        .ok_or_else(|| anyhow!("EPSV reply has an invalid delimiter layout"))?;
    std::str::from_utf8(&bytes[port_start..port_end])
        .map_err(|err| anyhow!("invalid EPSV port: {err}"))?
        .parse::<u16>()
        .map_err(|err| anyhow!("invalid EPSV port: {err}"))
}

fn parse_pasv_addr(reply: &FtpReply) -> Result<SocketAddr> {
    let text = reply.lines.join(" ");
    let start = text
        .find('(')
        .ok_or_else(|| anyhow!("PASV reply missing tuple"))?;
    let end = text[start + 1..]
        .find(')')
        .map(|offset| start + 1 + offset)
        .ok_or_else(|| anyhow!("PASV reply missing tuple terminator"))?;
    let numbers = text[start + 1..end]
        .split(',')
        .map(str::trim)
        .map(str::parse::<u8>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| anyhow!("invalid PASV tuple: {err}"))?;
    if numbers.len() != 6 {
        return Err(anyhow!("PASV reply must contain six numbers"));
    }
    let ip = Ipv4Addr::new(numbers[0], numbers[1], numbers[2], numbers[3]);
    let port = (u16::from(numbers[4]) << 8) | u16::from(numbers[5]);
    Ok(SocketAddr::new(ip.into(), port))
}

pub(super) async fn active_data_listener(control: &TcpStream) -> Result<TcpListener> {
    let local = control.local_addr()?;
    let ip = match local.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => {
            return Err(anyhow!("FTP active LIST requires an IPv4 control socket"));
        }
    };
    TcpListener::bind(SocketAddr::new(ip.into(), 0))
        .await
        .map_err(Into::into)
}

pub(super) fn port_command(addr: SocketAddr) -> Result<String> {
    let ip = match addr.ip() {
        std::net::IpAddr::V4(ip) => ip.octets(),
        std::net::IpAddr::V6(_) => return Err(anyhow!("FTP PORT command requires IPv4")),
    };
    let port = addr.port();
    Ok(format!(
        "PORT {},{},{},{},{},{}",
        ip[0],
        ip[1],
        ip[2],
        ip[3],
        port / 256,
        port % 256
    ))
}

pub(super) async fn accept_active_data(
    listener: TcpListener,
    expected_peer: std::net::IpAddr,
    deadline: FtpDeadline,
) -> Result<TcpStream> {
    loop {
        match timeout(deadline.remaining()?, listener.accept()).await {
            Err(_) => return Err(anyhow::Error::new(OperationTimedOut)),
            Ok(Ok((stream, peer))) => {
                if !active_data_peer_allowed(expected_peer, peer.ip()) {
                    warn!(
                        expected = %expected_peer,
                        actual = %peer.ip(),
                        "rejecting FTP active-mode data connection from unexpected peer"
                    );
                    continue;
                }
                return Ok(stream);
            }
            Ok(Err(err)) => return Err(err.into()),
        }
    }
}

pub(super) fn active_data_peer_allowed(
    expected_peer: std::net::IpAddr,
    actual_peer: std::net::IpAddr,
) -> bool {
    expected_peer == actual_peer
}

#[cfg(test)]
mod epsv_tests {
    use super::*;

    fn reply(tuple: &str) -> FtpReply {
        FtpReply {
            code: 229,
            lines: vec![format!("Entering Extended Passive Mode ({tuple})")],
        }
    }

    fn reply_line(line: &str) -> FtpReply {
        FtpReply {
            code: 229,
            lines: vec![line.to_string()],
        }
    }

    #[test]
    fn epsv_ignores_trailing_reply_text() {
        // Framed RFC 2428 tuples: outer parens plus four identical delimiters.
        // Unframed compatibility-tolerance forms are covered separately below.
        for line in [
            "Entering Extended Passive Mode (|||6446|) ready :)",
            "Entering Extended Passive Mode (|||6446|) (session ok)",
            "Entering Extended Passive Mode ()))6446)) ready :)",
        ] {
            assert_eq!(parse_epsv_port(&reply_line(line)).unwrap(), 6446, "{line}");
        }
    }

    #[test]
    fn epsv_accepts_reply_delimiter() {
        assert_eq!(parse_epsv_port(&reply("|||6446|")).unwrap(), 6446);
        assert_eq!(parse_epsv_port(&reply("!!!6446!")).unwrap(), 6446);
    }

    #[test]
    fn epsv_accepts_delimiters_that_appear_in_port_or_are_parentheses() {
        // `reply` wraps its argument in `(` + `)`, so each case below is a
        // framed tuple whose delimiter appears in the port or is a paren:
        // `(66664466)` (delimiter `6`), `()))6446))` (delimiter `)`), and
        // `((((6446()` (delimiter `(`).
        assert_eq!(parse_epsv_port(&reply("66664466")).unwrap(), 6446);
        assert_eq!(parse_epsv_port(&reply(")))6446)")).unwrap(), 6446);
        assert_eq!(parse_epsv_port(&reply("(((6446(")).unwrap(), 6446);
    }

    #[test]
    fn epsv_tolerates_missing_outer_paren_for_paren_delimiter() {
        // Compatibility tolerance: curl tolerates a missing outer paren while
        // Apache rejects it. With a `)` delimiter the tuple terminator doubles
        // as the line's only `)`, so `reply_line` (which, unlike `reply`, does
        // not append an outer `)`) still parses. A `|`-delimited line such as
        // `Entering Extended Passive Mode (|||6446| ready` has no terminator
        // and is rejected, so only the paren-delimited unframed form is shown.
        for line in [
            "Entering Extended Passive Mode ()))6446)",
            "Entering Extended Passive Mode ()))6446) ready :)",
        ] {
            assert_eq!(parse_epsv_port(&reply_line(line)).unwrap(), 6446, "{line}");
        }
    }

    #[test]
    fn epsv_rejects_mixed_delimiters() {
        assert!(parse_epsv_port(&reply("!||6446|")).is_err());
    }
}
