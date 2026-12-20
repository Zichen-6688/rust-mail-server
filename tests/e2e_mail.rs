use std::time::Duration;

use base64::Engine;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use youju::config::Config;
use youju::store::Store;
use youju::{start, BoundServer};

struct TestServer {
    _dir: tempfile::TempDir,
    server: BoundServer,
    user: String,
    password: String,
}

impl TestServer {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().to_path_buf(),
            hostname: "mail.localhost".into(),
            bind: "127.0.0.1".into(),
            smtp_port: 0,
            submission_port: 0,
            pop3_port: 0,
            domains: vec!["localhost".into()],
            ..Config::default()
        };

        let store = Store::open(&config).unwrap();
        let user = "alice@localhost".to_string();
        let password = "alice-secret".to_string();
        store.add_user(&user, &password).unwrap();
        store.add_user("bob@localhost", "bob-secret").unwrap();

        let server = start(config).await.unwrap();
        Self {
            _dir: dir,
            server,
            user,
            password,
        }
    }
}

struct Client {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl Client {
    async fn connect(addr: std::net::SocketAddr) -> Self {
        let stream = timeout(Duration::from_secs(5), TcpStream::connect(addr))
            .await
            .unwrap()
            .unwrap();
        let (read, write) = stream.into_split();
        Self {
            reader: BufReader::new(read),
            writer: write,
        }
    }

    async fn read_line(&mut self) -> String {
        let mut line = String::new();
        timeout(Duration::from_secs(5), self.reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        line
    }

    async fn read_smtp_reply(&mut self) -> String {
        let mut full = String::new();
        loop {
            let line = self.read_line().await;
            full.push_str(&line);
            if line.len() >= 4 && line.as_bytes()[3] == b' ' {
                break;
            }
            if line.len() < 4 {
                break;
            }
        }
        full
    }

    async fn read_until_dot(&mut self) -> String {
        let mut full = String::new();
        loop {
            let line = self.read_line().await;
            if line == ".\r\n" || line == ".\n" {
                break;
            }
            full.push_str(&line);
        }
        full
    }

    async fn send(&mut self, line: &str) {
        self.writer
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .unwrap();
        self.writer.flush().await.unwrap();
    }
}

#[tokio::test]
async fn smtp_to_pop3_roundtrip_rejects_bad_password_and_relay() {
    let ts = TestServer::start().await;
    let subject = "Youju e2e";
    let body = "hello from smtp to pop3";

    // Deliver a local message over the inbound SMTP port.
    let mut smtp = Client::connect(ts.server.smtp_addr).await;
    let banner = smtp.read_line().await;
    assert!(banner.starts_with("220"), "banner: {banner}");
    smtp.send("EHLO tester.localhost").await;
    let ehlo = smtp.read_smtp_reply().await;
    assert!(ehlo.contains("250"), "ehlo: {ehlo}");

    smtp.send("MAIL FROM:<bob@localhost>").await;
    let mail = smtp.read_line().await;
    assert!(mail.starts_with("250"), "mail: {mail}");

    smtp.send(&format!("RCPT TO:<{}>", ts.user)).await;
    let rcpt = smtp.read_line().await;
    assert!(rcpt.starts_with("250"), "rcpt: {rcpt}");

    smtp.send("DATA").await;
    let data = smtp.read_line().await;
    assert!(data.starts_with("354"), "data: {data}");
    smtp.send("From: bob@localhost").await;
    smtp.send(&format!("To: {}", ts.user)).await;
    smtp.send(&format!("Subject: {subject}")).await;
    smtp.send("").await;
    smtp.send(body).await;
    smtp.send(".").await;
    let queued = smtp.read_line().await;
    assert!(queued.starts_with("250"), "queued: {queued}");
    smtp.send("QUIT").await;
    let _ = smtp.read_line().await;

    // Bad POP3 password is rejected.
    let mut pop_bad = Client::connect(ts.server.pop3_addr).await;
    let pop_banner = pop_bad.read_line().await;
    assert!(pop_banner.starts_with("+OK"), "pop banner: {pop_banner}");
    pop_bad.send(&format!("USER {}", ts.user)).await;
    let user_reply = pop_bad.read_line().await;
    assert!(user_reply.starts_with("+OK"), "user: {user_reply}");
    pop_bad.send("PASS wrong-password").await;
    let bad = pop_bad.read_line().await;
    assert!(bad.starts_with("-ERR"), "bad pass: {bad}");
    pop_bad.send("QUIT").await;
    let _ = pop_bad.read_line().await;

    // Good login retrieves the same message.
    let mut pop = Client::connect(ts.server.pop3_addr).await;
    let _ = pop.read_line().await;
    pop.send(&format!("USER {}", ts.user)).await;
    assert!(pop.read_line().await.starts_with("+OK"));
    pop.send(&format!("PASS {}", ts.password)).await;
    let pass = pop.read_line().await;
    assert!(pass.starts_with("+OK"), "pass: {pass}");
    pop.send("STAT").await;
    let stat = pop.read_line().await;
    assert!(stat.starts_with("+OK 1 "), "stat: {stat}");
    pop.send("RETR 1").await;
    let retr = pop.read_line().await;
    assert!(retr.starts_with("+OK"), "retr: {retr}");
    let message = pop.read_until_dot().await;
    assert!(
        message.contains(&format!("Subject: {subject}")),
        "missing subject in {message}"
    );
    assert!(message.contains(body), "missing body in {message}");
    pop.send("QUIT").await;
    let _ = pop.read_line().await;

    // Relaying to an external domain is refused on inbound SMTP.
    let mut smtp = Client::connect(ts.server.smtp_addr).await;
    let _ = smtp.read_line().await;
    smtp.send("EHLO tester.localhost").await;
    let _ = smtp.read_smtp_reply().await;
    smtp.send("MAIL FROM:<alice@localhost>").await;
    assert!(smtp.read_line().await.starts_with("250"));
    smtp.send("RCPT TO:<outsider@example.com>").await;
    let relay = smtp.read_line().await;
    assert!(
        relay.starts_with("550"),
        "expected relay refusal, got {relay}"
    );
    smtp.send("QUIT").await;

    // Submission requires authentication.
    let mut sub = Client::connect(ts.server.submission_addr).await;
    let _ = sub.read_line().await;
    sub.send("EHLO tester.localhost").await;
    let _ = sub.read_smtp_reply().await;
    sub.send("MAIL FROM:<alice@localhost>").await;
    let unauth = sub.read_line().await;
    assert!(
        unauth.starts_with("530"),
        "expected auth required, got {unauth}"
    );

    // Authenticated submission can deliver locally, still cannot relay.
    let token =
        base64::engine::general_purpose::STANDARD.encode(b"\0alice@localhost\0alice-secret");
    sub.send(&format!("AUTH PLAIN {token}")).await;
    let auth = sub.read_line().await;
    assert!(auth.starts_with("235"), "auth: {auth}");
    sub.send("MAIL FROM:<alice@localhost>").await;
    assert!(sub.read_line().await.starts_with("250"));
    sub.send("RCPT TO:<remote@example.net>").await;
    let relay2 = sub.read_line().await;
    assert!(
        relay2.starts_with("550"),
        "expected authenticated relay refusal, got {relay2}"
    );
    sub.send("RSET").await;
    assert!(sub.read_line().await.starts_with("250"));
    sub.send("MAIL FROM:<alice@localhost>").await;
    assert!(sub.read_line().await.starts_with("250"));
    sub.send("RCPT TO:<bob@localhost>").await;
    assert!(sub.read_line().await.starts_with("250"));
    sub.send("DATA").await;
    assert!(sub.read_line().await.starts_with("354"));
    sub.send("Subject: submitted").await;
    sub.send("").await;
    sub.send("local submission works").await;
    sub.send(".").await;
    assert!(sub.read_line().await.starts_with("250"));
    sub.send("QUIT").await;

    ts.server.shutdown().await;
}

#[tokio::test]
async fn submission_rejects_bad_smtp_password() {
    let ts = TestServer::start().await;
    let mut sub = Client::connect(ts.server.submission_addr).await;
    let _ = sub.read_line().await;
    sub.send("EHLO tester.localhost").await;
    let _ = sub.read_smtp_reply().await;
    let token = base64::engine::general_purpose::STANDARD.encode(b"\0alice@localhost\0wrong");
    sub.send(&format!("AUTH PLAIN {token}")).await;
    let auth = sub.read_line().await;
    assert!(auth.starts_with("535"), "auth: {auth}");
    sub.send("QUIT").await;
    ts.server.shutdown().await;
}
