use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::addr::resolve_login;
use crate::proto_io::ProtoStream;
use crate::server::ServerCtx;
use crate::store::StoredMessage;

const CMD_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_LINE: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PopState {
    Authorization,
    Transaction,
}

struct PopSession {
    state: PopState,
    tls_active: bool,
    pending_user: Option<String>,
    mailbox: Option<String>,
    messages: Vec<StoredMessage>,
    deleted: Vec<bool>,
}

impl PopSession {
    fn new(tls_active: bool) -> Self {
        Self {
            state: PopState::Authorization,
            tls_active,
            pending_user: None,
            mailbox: None,
            messages: Vec::new(),
            deleted: Vec::new(),
        }
    }

    fn reset_after_tls(&mut self) {
        self.tls_active = true;
        self.state = PopState::Authorization;
        self.pending_user = None;
        self.mailbox = None;
        self.messages.clear();
        self.deleted.clear();
    }
}

pub async fn handle_pop3_connection(
    stream: TcpStream,
    ctx: Arc<ServerCtx>,
    tls: Option<TlsAcceptor>,
) {
    let peer = stream.peer_addr().ok();
    if let Err(err) = run_plain(stream, ctx, tls).await {
        debug!(?peer, error = %err, "POP3 connection ended with error");
    }
}

async fn run_plain(
    stream: TcpStream,
    ctx: Arc<ServerCtx>,
    tls: Option<TlsAcceptor>,
) -> anyhow::Result<()> {
    let mut proto = ProtoStream::new(stream);
    proto
        .write_line(&format!("+OK {} POP3 youju ready", ctx.config.hostname))
        .await?;
    let mut session = PopSession::new(false);
    loop {
        match step(&mut proto, &mut session, &ctx, tls.is_some()).await? {
            Step::Continue => {}
            Step::Quit => break,
            Step::StartTls => {
                let Some(acceptor) = tls.clone() else {
                    proto.write_line("-ERR STLS not available").await?;
                    continue;
                };
                if !proto.buffer_is_empty() {
                    proto
                        .write_line("-ERR pipelining after STLS is not supported")
                        .await?;
                    break;
                }
                proto.write_line("+OK begin TLS").await?;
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

enum Step {
    Continue,
    Quit,
    StartTls,
}

async fn step<S: AsyncRead + AsyncWrite + Unpin>(
    proto: &mut ProtoStream<S>,
    session: &mut PopSession,
    ctx: &ServerCtx,
    tls_available: bool,
) -> anyhow::Result<Step> {
    let line = match timeout(CMD_TIMEOUT, proto.read_line(MAX_LINE)).await {
        Ok(Ok(Some(line))) => line,
        Ok(Ok(None)) => return Ok(Step::Quit),
        Ok(Err(err)) => {
            let _ = proto.write_line("-ERR invalid line").await;
            return Err(err.into());
        }
        Err(_) => {
            let _ = proto.write_line("-ERR timeout").await;
            return Ok(Step::Quit);
        }
    };

    let (cmd, arg) = split_cmd(&line);
    let cmd_upper = cmd.to_ascii_uppercase();
    debug!(cmd = %cmd_upper, "POP3 command");

    match cmd_upper.as_str() {
        "CAPA" => write_capa(proto, tls_available && !session.tls_active).await?,
        "STLS" => {
            if session.state != PopState::Authorization {
                proto
                    .write_line("-ERR STLS only allowed before login")
                    .await?;
            } else if session.tls_active {
                proto.write_line("-ERR TLS already active").await?;
            } else if !tls_available {
                proto.write_line("-ERR STLS not available").await?;
            } else {
                return Ok(Step::StartTls);
            }
        }
        "USER" => {
            if session.state != PopState::Authorization {
                proto.write_line("-ERR already logged in").await?;
            } else if arg.is_empty() {
                proto.write_line("-ERR USER requires a name").await?;
            } else {
                session.pending_user = Some(arg.to_string());
                proto.write_line("+OK send PASS").await?;
            }
        }
        "PASS" => {
            if session.state != PopState::Authorization {
                proto.write_line("-ERR already logged in").await?;
            } else if session.pending_user.is_none() {
                proto.write_line("-ERR send USER first").await?;
            } else {
                let login = session.pending_user.clone().unwrap();
                handle_pass(proto, session, ctx, &login, arg).await?;
            }
        }
        "STAT" => {
            require_transaction(proto, session, |s| {
                let (count, size) = visible_stats(s);
                format!("+OK {count} {size}")
            })
            .await?
        }
        "LIST" => {
            if session.state != PopState::Transaction {
                proto.write_line("-ERR not logged in").await?;
            } else if arg.is_empty() {
                proto.write_line("+OK scan listing follows").await?;
                for (idx, msg) in session.messages.iter().enumerate() {
                    if !session.deleted[idx] {
                        proto
                            .write_line(&format!("{} {}", idx + 1, msg.size))
                            .await?;
                    }
                }
                proto.write_line(".").await?;
            } else if let Some(idx) = parse_msg_index(arg, session) {
                let msg = &session.messages[idx];
                proto
                    .write_line(&format!("+OK {} {}", idx + 1, msg.size))
                    .await?;
            } else {
                proto.write_line("-ERR no such message").await?;
            }
        }
        "UIDL" => {
            if session.state != PopState::Transaction {
                proto.write_line("-ERR not logged in").await?;
            } else if arg.is_empty() {
                proto.write_line("+OK unique-id listing follows").await?;
                for (idx, msg) in session.messages.iter().enumerate() {
                    if !session.deleted[idx] {
                        proto
                            .write_line(&format!("{} {}", idx + 1, msg.uid))
                            .await?;
                    }
                }
                proto.write_line(".").await?;
            } else if let Some(idx) = parse_msg_index(arg, session) {
                let msg = &session.messages[idx];
                proto
                    .write_line(&format!("+OK {} {}", idx + 1, msg.uid))
                    .await?;
            } else {
                proto.write_line("-ERR no such message").await?;
            }
        }
        "RETR" => {
            if session.state != PopState::Transaction {
                proto.write_line("-ERR not logged in").await?;
            } else if let Some(idx) = parse_msg_index(arg, session) {
                retr(proto, session, ctx, idx, None).await?;
            } else {
                proto.write_line("-ERR no such message").await?;
            }
        }
        "TOP" => {
            if session.state != PopState::Transaction {
                proto.write_line("-ERR not logged in").await?;
            } else {
                let mut parts = arg.split_whitespace();
                let msg_arg = parts.next().unwrap_or("");
                let lines_arg = parts.next().unwrap_or("");
                match (
                    parse_msg_index(msg_arg, session),
                    lines_arg.parse::<usize>(),
                ) {
                    (Some(idx), Ok(n)) => retr(proto, session, ctx, idx, Some(n)).await?,
                    _ => proto.write_line("-ERR invalid TOP arguments").await?,
                }
            }
        }
        "DELE" => {
            if session.state != PopState::Transaction {
                proto.write_line("-ERR not logged in").await?;
            } else if let Some(idx) = parse_msg_index(arg, session) {
                session.deleted[idx] = true;
                proto
                    .write_line(&format!("+OK message {} deleted", idx + 1))
                    .await?;
            } else {
                proto.write_line("-ERR no such message").await?;
            }
        }
        "RSET" => {
            if session.state != PopState::Transaction {
                proto.write_line("-ERR not logged in").await?;
            } else {
                session.deleted.fill(false);
                proto.write_line("+OK maildrop restored").await?;
            }
        }
        "NOOP" => {
            if session.state != PopState::Transaction {
                proto.write_line("-ERR not logged in").await?;
            } else {
                proto.write_line("+OK").await?;
            }
        }
        "QUIT" => {
            if session.state == PopState::Transaction {
                commit_deletes(session, ctx);
            }
            proto.write_line("+OK bye").await?;
            return Ok(Step::Quit);
        }
        "" => proto.write_line("-ERR empty command").await?,
        _ => proto.write_line("-ERR unknown command").await?,
    }
    Ok(Step::Continue)
}

async fn handle_pass<S: AsyncRead + AsyncWrite + Unpin>(
    proto: &mut ProtoStream<S>,
    session: &mut PopSession,
    ctx: &ServerCtx,
    login: &str,
    password: &str,
) -> anyhow::Result<()> {
    let address = match resolve_login(login, ctx.config.default_domain()) {
        Ok(addr) => addr,
        Err(_) => {
            proto.write_line("-ERR authentication failed").await?;
            session.pending_user = None;
            return Ok(());
        }
    };
    if ctx.store.authenticate(&address, password).unwrap_or(false) {
        match ctx.store.list_messages(&address) {
            Ok(messages) => {
                info!(user = %address, count = messages.len(), "POP3 login succeeded");
                session.deleted = vec![false; messages.len()];
                session.messages = messages;
                session.mailbox = Some(address);
                session.state = PopState::Transaction;
                session.pending_user = None;
                proto.write_line("+OK mailbox locked and ready").await?;
            }
            Err(err) => {
                warn!(error = %err, "failed to open mailbox");
                proto.write_line("-ERR unable to open mailbox").await?;
            }
        }
    } else {
        warn!(user = %address, "POP3 login failed");
        session.pending_user = None;
        proto.write_line("-ERR authentication failed").await?;
    }
    Ok(())
}

async fn retr<S: AsyncRead + AsyncWrite + Unpin>(
    proto: &mut ProtoStream<S>,
    session: &PopSession,
    ctx: &ServerCtx,
    idx: usize,
    top_lines: Option<usize>,
) -> anyhow::Result<()> {
    let mailbox = session.mailbox.as_deref().unwrap_or("");
    let id = session.messages[idx].id;
    let raw = match ctx.store.read_message(mailbox, id) {
        Ok(data) => data,
        Err(_) => {
            proto.write_line("-ERR unable to read message").await?;
            return Ok(());
        }
    };
    proto
        .write_line(&format!("+OK {} octets", raw.len()))
        .await?;
    let text = String::from_utf8_lossy(&raw);
    let payload = if let Some(n) = top_lines {
        top_payload(&text, n)
    } else {
        text.into_owned()
    };
    write_dot_stuffed(proto, &payload).await?;
    proto.write_line(".").await?;
    Ok(())
}

fn top_payload(text: &str, body_lines: usize) -> String {
    let normalized = text.replace("\r\n", "\n");
    let mut lines = normalized.split('\n');
    let mut out = Vec::new();
    let mut in_body = false;
    let mut remaining = body_lines;
    for line in lines.by_ref() {
        if !in_body {
            out.push(line.to_string());
            if line.is_empty() {
                in_body = true;
            }
            continue;
        }
        if remaining == 0 {
            break;
        }
        out.push(line.to_string());
        remaining -= 1;
    }
    let mut joined = out.join("\r\n");
    if !joined.ends_with("\r\n") {
        joined.push_str("\r\n");
    }
    joined
}

async fn write_dot_stuffed<S: AsyncRead + AsyncWrite + Unpin>(
    proto: &mut ProtoStream<S>,
    text: &str,
) -> anyhow::Result<()> {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<&str> = normalized.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    for line in lines {
        if line.starts_with('.') {
            proto.write_bytes(b".").await?;
        }
        proto.write_bytes(line.as_bytes()).await?;
        proto.write_bytes(b"\r\n").await?;
    }
    proto.flush().await?;
    Ok(())
}

fn commit_deletes(session: &PopSession, ctx: &ServerCtx) {
    let Some(mailbox) = session.mailbox.as_deref() else {
        return;
    };
    let ids: Vec<u64> = session
        .messages
        .iter()
        .enumerate()
        .filter(|(idx, _)| session.deleted.get(*idx).copied().unwrap_or(false))
        .map(|(_, msg)| msg.id)
        .collect();
    if let Err(err) = ctx.store.delete_messages(mailbox, &ids) {
        warn!(error = %err, "failed to commit POP3 deletes");
    }
}

async fn write_capa<S: AsyncRead + AsyncWrite + Unpin>(
    proto: &mut ProtoStream<S>,
    advertise_stls: bool,
) -> anyhow::Result<()> {
    proto.write_line("+OK capability list follows").await?;
    proto.write_line("USER").await?;
    proto.write_line("UIDL").await?;
    proto.write_line("TOP").await?;
    proto.write_line("PIPELINING").await?;
    if advertise_stls {
        proto.write_line("STLS").await?;
    }
    proto.write_line(".").await?;
    Ok(())
}

async fn require_transaction<S, F>(
    proto: &mut ProtoStream<S>,
    session: &PopSession,
    f: F,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&PopSession) -> String,
{
    if session.state != PopState::Transaction {
        proto.write_line("-ERR not logged in").await?;
    } else {
        proto.write_line(&f(session)).await?;
    }
    Ok(())
}

fn visible_stats(session: &PopSession) -> (usize, usize) {
    let mut count = 0;
    let mut size = 0;
    for (idx, msg) in session.messages.iter().enumerate() {
        if !session.deleted[idx] {
            count += 1;
            size += msg.size;
        }
    }
    (count, size)
}

fn parse_msg_index(arg: &str, session: &PopSession) -> Option<usize> {
    let n: usize = arg.trim().parse().ok()?;
    if n == 0 || n > session.messages.len() {
        return None;
    }
    let idx = n - 1;
    if session.deleted[idx] {
        None
    } else {
        Some(idx)
    }
}

fn split_cmd(line: &str) -> (&str, &str) {
    match line.split_once(char::is_whitespace) {
        Some((cmd, rest)) => (cmd, rest.trim()),
        None => (line, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_keeps_headers_and_n_body_lines() {
        let raw = "Subject: hi\r\nFrom: a@b\r\n\r\nline1\r\nline2\r\nline3\r\n";
        let top = top_payload(raw, 1);
        assert!(top.contains("Subject: hi"));
        assert!(top.contains("line1"));
        assert!(!top.contains("line2"));
    }
}
