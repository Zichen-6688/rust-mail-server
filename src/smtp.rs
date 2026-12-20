use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::addr::{domain_of, normalize_address, resolve_login};
use crate::proto_io::ProtoStream;
use crate::server::ServerCtx;

const CMD_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_LINE: usize = 4096;
const MAX_DATA_LINE: usize = 100_000;

#[derive(Clone, Copy, Debug)]
pub enum SmtpMode {
    /// Inbound MX-style port: local delivery without AUTH; never relays.
    Inbound,
    /// Submission port: AUTH required before MAIL; never relays.
    Submission,
}

#[derive(Debug)]
enum Step {
    Continue,
    Quit,
    StartTls,
}

struct SmtpSession {
    mode: SmtpMode,
    peer: Option<SocketAddr>,
    tls_active: bool,
    greeted: bool,
    authenticated: Option<String>,
    mail_from: Option<String>,
    rcpts: Vec<String>,
}

impl SmtpSession {
    fn new(mode: SmtpMode, peer: Option<SocketAddr>, tls_active: bool) -> Self {
        Self {
            mode,
            peer,
            tls_active,
            greeted: false,
            authenticated: None,
            mail_from: None,
            rcpts: Vec::new(),
        }
    }

    fn reset_transaction(&mut self) {
        self.mail_from = None;
        self.rcpts.clear();
    }

    fn reset_after_tls(&mut self) {
        self.tls_active = true;
        self.greeted = false;
        self.authenticated = None;
        self.reset_transaction();
    }
}

pub async fn handle_smtp_connection(
    stream: TcpStream,
    ctx: Arc<ServerCtx>,
    mode: SmtpMode,
    tls: Option<TlsAcceptor>,
) {
    let peer = stream.peer_addr().ok();
    if let Err(err) = run_plain(stream, ctx, mode, tls, peer).await {
        debug!(?peer, error = %err, "SMTP connection ended with error");
    }
}

async fn run_plain(
    stream: TcpStream,
    ctx: Arc<ServerCtx>,
    mode: SmtpMode,
    tls: Option<TlsAcceptor>,
    peer: Option<SocketAddr>,
) -> anyhow::Result<()> {
    let mut proto = ProtoStream::new(stream);
    proto
        .write_line(&format!("220 {} ESMTP youju", ctx.config.hostname))
        .await?;
    let mut session = SmtpSession::new(mode, peer, false);
    loop {
        match step(&mut proto, &mut session, &ctx, tls.is_some()).await? {
            Step::Continue => {}
            Step::Quit => break,
            Step::StartTls => {
                let Some(acceptor) = tls.clone() else {
                    proto.write_line("454 TLS not available").await?;
                    continue;
                };
                if !proto.buffer_is_empty() {
                    proto
                        .write_line("501 pipelining after STARTTLS is not supported")
                        .await?;
                    break;
                }
                proto.write_line("220 Ready to start TLS").await?;
                let tcp = proto.into_inner();
                let tls_stream = acceptor.accept(tcp).await?;
                let mut proto = ProtoStream::new(tls_stream);
                session.reset_after_tls();
                while let Step::Continue = step(&mut proto, &mut session, &ctx, false).await? {}
                break;
            }
        }
    }
    Ok(())
}

async fn step<S: AsyncRead + AsyncWrite + Unpin>(
    proto: &mut ProtoStream<S>,
    session: &mut SmtpSession,
    ctx: &ServerCtx,
    tls_available: bool,
) -> anyhow::Result<Step> {
    let line = match timeout(CMD_TIMEOUT, proto.read_line(MAX_LINE)).await {
        Ok(Ok(Some(line))) => line,
        Ok(Ok(None)) => return Ok(Step::Quit),
        Ok(Err(err)) => {
            let _ = proto.write_line("500 line too long or invalid").await;
            return Err(err.into());
        }
        Err(_) => {
            let _ = proto.write_line("421 timeout").await;
            return Ok(Step::Quit);
        }
    };

    let (cmd, arg) = split_cmd(&line);
    let cmd_upper = cmd.to_ascii_uppercase();
    debug!(cmd = %cmd_upper, "SMTP command");

    match cmd_upper.as_str() {
        "EHLO" | "HELO" => {
            if arg.is_empty() {
                proto.write_line("501 EHLO requires a hostname").await?;
                return Ok(Step::Continue);
            }
            session.greeted = true;
            session.reset_transaction();
            if cmd_upper == "HELO" {
                proto
                    .write_line(&format!("250 {} greets {arg}", ctx.config.hostname))
                    .await?;
            } else {
                write_ehlo(proto, ctx, session, tls_available).await?;
            }
        }
        "STARTTLS" => {
            if session.tls_active {
                proto.write_line("503 TLS already active").await?;
            } else if !tls_available {
                proto.write_line("454 TLS not available").await?;
            } else if !arg.is_empty() {
                proto.write_line("501 STARTTLS takes no arguments").await?;
            } else {
                return Ok(Step::StartTls);
            }
        }
        "AUTH" => {
            handle_auth(proto, session, ctx, arg).await?;
        }
        "MAIL" => {
            if !session.greeted {
                proto.write_line("503 send EHLO first").await?;
                return Ok(Step::Continue);
            }
            if matches!(session.mode, SmtpMode::Submission) && session.authenticated.is_none() {
                proto
                    .write_line("530 authentication required for submission")
                    .await?;
                return Ok(Step::Continue);
            }
            if session.mail_from.is_some() {
                proto.write_line("503 nested MAIL command").await?;
                return Ok(Step::Continue);
            }
            match parse_mail_path(arg, "FROM") {
                Ok(path) => {
                    session.mail_from = Some(path);
                    session.rcpts.clear();
                    proto.write_line("250 OK").await?;
                }
                Err(msg) => proto.write_line(&format!("501 {msg}")).await?,
            }
        }
        "RCPT" => {
            if session.mail_from.is_none() {
                proto.write_line("503 need MAIL first").await?;
                return Ok(Step::Continue);
            }
            match parse_mail_path(arg, "TO") {
                Ok(path) => handle_rcpt(proto, session, ctx, &path).await?,
                Err(msg) => proto.write_line(&format!("501 {msg}")).await?,
            }
        }
        "DATA" => {
            if session.mail_from.is_none() || session.rcpts.is_empty() {
                proto.write_line("503 need MAIL and RCPT first").await?;
                return Ok(Step::Continue);
            }
            proto
                .write_line("354 end data with <CR><LF>.<CR><LF>")
                .await?;
            match read_data(proto, ctx.config.max_message_bytes).await {
                Ok(data) => {
                    deliver_message(ctx, session, &data).await?;
                    proto.write_line("250 OK queued").await?;
                    session.reset_transaction();
                }
                Err(DataError::TooLarge) => {
                    proto.write_line("552 message exceeds size limit").await?;
                    session.reset_transaction();
                }
                Err(DataError::Io(err)) => return Err(err.into()),
            }
        }
        "RSET" => {
            session.reset_transaction();
            proto.write_line("250 OK").await?;
        }
        "NOOP" => proto.write_line("250 OK").await?,
        "QUIT" => {
            proto
                .write_line(&format!("221 {} closing", ctx.config.hostname))
                .await?;
            return Ok(Step::Quit);
        }
        "VRFY" | "EXPN" => proto.write_line("252 cannot VRFY user").await?,
        "HELP" => proto.write_line("214 SMTP youju").await?,
        "" => proto.write_line("500 empty command").await?,
        _ => proto.write_line("502 command not implemented").await?,
    }
    Ok(Step::Continue)
}

async fn write_ehlo<S: AsyncRead + AsyncWrite + Unpin>(
    proto: &mut ProtoStream<S>,
    ctx: &ServerCtx,
    session: &SmtpSession,
    tls_available: bool,
) -> anyhow::Result<()> {
    proto
        .write_line(&format!("250-{} greets you", ctx.config.hostname))
        .await?;
    proto.write_line("250-PIPELINING").await?;
    proto.write_line("250-8BITMIME").await?;
    proto
        .write_line(&format!("250-SIZE {}", ctx.config.max_message_bytes))
        .await?;
    if tls_available && !session.tls_active {
        proto.write_line("250-STARTTLS").await?;
    }
    proto.write_line("250 AUTH PLAIN LOGIN").await?;
    Ok(())
}

async fn handle_auth<S: AsyncRead + AsyncWrite + Unpin>(
    proto: &mut ProtoStream<S>,
    session: &mut SmtpSession,
    ctx: &ServerCtx,
    arg: &str,
) -> anyhow::Result<()> {
    if !session.greeted {
        proto.write_line("503 send EHLO first").await?;
        return Ok(());
    }
    if session.authenticated.is_some() {
        proto.write_line("503 already authenticated").await?;
        return Ok(());
    }
    let mut parts = arg.split_whitespace();
    let mechanism = parts.next().unwrap_or("").to_ascii_uppercase();
    let initial = parts.next().unwrap_or("");

    let (username, password) = match mechanism.as_str() {
        "PLAIN" => {
            let payload = if initial.is_empty() || initial == "=" {
                proto.write_line("334 ").await?;
                match timeout(CMD_TIMEOUT, proto.read_line(MAX_LINE)).await {
                    Ok(Ok(Some(line))) => line,
                    _ => {
                        proto.write_line("501 invalid AUTH PLAIN").await?;
                        return Ok(());
                    }
                }
            } else {
                initial.to_string()
            };
            match decode_plain(&payload) {
                Ok(pair) => pair,
                Err(_) => {
                    proto.write_line("501 invalid AUTH PLAIN payload").await?;
                    return Ok(());
                }
            }
        }
        "LOGIN" => {
            let user_b64 = if initial.is_empty() {
                proto.write_line("334 VXNlcm5hbWU6").await?;
                match timeout(CMD_TIMEOUT, proto.read_line(MAX_LINE)).await {
                    Ok(Ok(Some(line))) => line,
                    _ => {
                        proto.write_line("501 invalid AUTH LOGIN").await?;
                        return Ok(());
                    }
                }
            } else {
                initial.to_string()
            };
            proto.write_line("334 UGFzc3dvcmQ6").await?;
            let pass_b64 = match timeout(CMD_TIMEOUT, proto.read_line(MAX_LINE)).await {
                Ok(Ok(Some(line))) => line,
                _ => {
                    proto.write_line("501 invalid AUTH LOGIN").await?;
                    return Ok(());
                }
            };
            let username = decode_b64_string(&user_b64).unwrap_or_default();
            let password = decode_b64_string(&pass_b64).unwrap_or_default();
            (username, password)
        }
        "" => {
            proto.write_line("501 AUTH requires a mechanism").await?;
            return Ok(());
        }
        _ => {
            proto
                .write_line("504 unsupported authentication mechanism")
                .await?;
            return Ok(());
        }
    };

    let address = match resolve_login(&username, ctx.config.default_domain()) {
        Ok(addr) => addr,
        Err(_) => {
            warn!(peer = ?session.peer, "SMTP AUTH failed: invalid username");
            proto
                .write_line("535 authentication credentials invalid")
                .await?;
            return Ok(());
        }
    };

    if ctx.store.authenticate(&address, &password).unwrap_or(false) {
        info!(user = %address, peer = ?session.peer, "SMTP AUTH succeeded");
        session.authenticated = Some(address);
        proto.write_line("235 authentication successful").await?;
    } else {
        warn!(user = %address, peer = ?session.peer, "SMTP AUTH failed");
        proto
            .write_line("535 authentication credentials invalid")
            .await?;
    }
    Ok(())
}

async fn handle_rcpt<S: AsyncRead + AsyncWrite + Unpin>(
    proto: &mut ProtoStream<S>,
    session: &mut SmtpSession,
    ctx: &ServerCtx,
    path: &str,
) -> anyhow::Result<()> {
    if path.is_empty() {
        proto.write_line("501 empty recipient").await?;
        return Ok(());
    }
    let address = match normalize_address(path) {
        Ok(addr) => addr,
        Err(_) => {
            proto.write_line("501 invalid recipient address").await?;
            return Ok(());
        }
    };
    let domain = domain_of(&address).unwrap_or_default();
    if !ctx.config.is_local_domain(&domain) {
        info!(
            recipient = %address,
            peer = ?session.peer,
            "refusing relay to external domain"
        );
        proto
            .write_line("550 relay to external domains is not allowed")
            .await?;
        return Ok(());
    }
    match ctx.store.user_exists(&address) {
        Ok(true) => {
            if !session.rcpts.contains(&address) {
                session.rcpts.push(address);
            }
            proto.write_line("250 OK").await?;
        }
        Ok(false) => {
            proto.write_line("550 no such local user").await?;
        }
        Err(err) => {
            warn!(error = %err, "failed to look up recipient");
            proto.write_line("451 local error").await?;
        }
    }
    Ok(())
}

async fn deliver_message(
    ctx: &ServerCtx,
    session: &SmtpSession,
    data: &[u8],
) -> anyhow::Result<()> {
    let from = session.mail_from.clone().unwrap_or_default();
    let stamped = stamp_message(ctx, session, &from, data);
    for rcpt in &session.rcpts {
        match ctx.store.deliver(rcpt, &stamped) {
            Ok(stored) => info!(
                recipient = %rcpt,
                id = stored.id,
                bytes = stored.size,
                "delivered local message"
            ),
            Err(err) => {
                warn!(recipient = %rcpt, error = %err, "delivery failed");
                anyhow::bail!("delivery failed for {rcpt}: {err}");
            }
        }
    }
    Ok(())
}

fn stamp_message(ctx: &ServerCtx, session: &SmtpSession, from: &str, data: &[u8]) -> Vec<u8> {
    let peer = session
        .peer
        .map(|p| p.to_string())
        .unwrap_or_else(|| "unknown".into());
    let date = rfc2822_now();
    let id = format!("{:x}", now_nanos());
    let proto = if session.tls_active {
        "ESMTPS"
    } else {
        "ESMTP"
    };
    let mut out = Vec::new();
    if !from.is_empty() {
        out.extend_from_slice(format!("Return-Path: <{from}>\r\n").as_bytes());
    } else {
        out.extend_from_slice(b"Return-Path: <>\r\n");
    }
    for rcpt in &session.rcpts {
        out.extend_from_slice(
            format!(
                "Received: from {peer} by {} with {proto} id {id} for <{rcpt}>; {date}\r\n",
                ctx.config.hostname
            )
            .as_bytes(),
        );
    }
    out.extend_from_slice(data);
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

enum DataError {
    TooLarge,
    Io(std::io::Error),
}

async fn read_data<S: AsyncRead + AsyncWrite + Unpin>(
    proto: &mut ProtoStream<S>,
    max_bytes: usize,
) -> Result<Vec<u8>, DataError> {
    let mut data = Vec::new();
    loop {
        let line = match timeout(CMD_TIMEOUT, proto.read_line(MAX_DATA_LINE)).await {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) => {
                return Err(DataError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed during DATA",
                )))
            }
            Ok(Err(err)) => return Err(DataError::Io(err)),
            Err(_) => {
                return Err(DataError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "DATA timeout",
                )))
            }
        };
        if line == "." {
            break;
        }
        let content = if let Some(stripped) = line.strip_prefix('.') {
            stripped
        } else {
            line.as_str()
        };
        if data.len() + content.len() + 2 > max_bytes {
            // Drain until terminator so the session can recover.
            loop {
                match timeout(CMD_TIMEOUT, proto.read_line(MAX_DATA_LINE)).await {
                    Ok(Ok(Some(l))) if l == "." => break,
                    Ok(Ok(Some(_))) => {}
                    _ => break,
                }
            }
            return Err(DataError::TooLarge);
        }
        data.extend_from_slice(content.as_bytes());
        data.extend_from_slice(b"\r\n");
    }
    Ok(data)
}

pub fn split_cmd(line: &str) -> (&str, &str) {
    match line.split_once(char::is_whitespace) {
        Some((cmd, rest)) => (cmd, rest.trim()),
        None => (line, ""),
    }
}

pub fn parse_mail_path(arg: &str, keyword: &str) -> Result<String, String> {
    let arg = arg.trim();
    let upper = arg.to_ascii_uppercase();
    let key = format!("{keyword}:");
    let Some(idx) = upper.find(&key) else {
        return Err(format!("expected {keyword}:"));
    };
    let mut rest = arg[idx + key.len()..].trim();
    if let Some(params) = rest.find(char::is_whitespace) {
        rest = rest[..params].trim();
    }
    if rest.starts_with('<') && rest.ends_with('>') && rest.len() >= 2 {
        rest = rest[1..rest.len() - 1].trim();
    }
    if rest.is_empty() {
        if keyword.eq_ignore_ascii_case("FROM") {
            return Ok(String::new());
        }
        return Err("empty path".into());
    }
    normalize_address(rest).map_err(|e| e.to_string())
}

fn decode_plain(payload: &str) -> Result<(String, String), ()> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(payload.trim())
        .map_err(|_| ())?;
    let mut parts = raw.split(|b| *b == 0);
    let _authzid = parts.next().ok_or(())?;
    let authcid = parts.next().ok_or(())?;
    let passwd = parts.next().ok_or(())?;
    let username = String::from_utf8(authcid.to_vec()).map_err(|_| ())?;
    let password = String::from_utf8(passwd.to_vec()).map_err(|_| ())?;
    Ok((username, password))
}

fn decode_b64_string(payload: &str) -> Result<String, ()> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(payload.trim())
        .map_err(|_| ())?;
    String::from_utf8(raw).map_err(|_| ())
}

fn rfc2822_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc2822)
        .unwrap_or_else(|_| "Thu, 01 Jan 1970 00:00:00 +0000".into())
}

fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mail_from_and_rcpt_to() {
        assert_eq!(
            parse_mail_path("FROM:<Alice@Example.Local>", "FROM").unwrap(),
            "alice@example.local"
        );
        assert_eq!(parse_mail_path("FROM:<>", "FROM").unwrap(), "");
        assert_eq!(
            parse_mail_path("TO:<bob@localhost> NOTIFY=NEVER", "TO").unwrap(),
            "bob@localhost"
        );
    }

    #[test]
    fn split_command() {
        assert_eq!(split_cmd("EHLO client.local"), ("EHLO", "client.local"));
        assert_eq!(split_cmd("QUIT"), ("QUIT", ""));
    }

    #[test]
    fn decode_auth_plain() {
        let payload =
            base64::engine::general_purpose::STANDARD.encode(b"\0alice@localhost\0secret");
        let (u, p) = decode_plain(&payload).unwrap();
        assert_eq!(u, "alice@localhost");
        assert_eq!(p, "secret");
    }
}
