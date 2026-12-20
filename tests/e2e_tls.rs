use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use youju::config::Config;
use youju::start;
use youju::store::Store;

#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn generate_cert(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
        ])
        .status()
        .expect("openssl");
    assert!(
        status.success(),
        "openssl failed to generate a test certificate"
    );
    (cert, key)
}

fn tls_connector() -> TlsConnector {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

async fn read_line<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> String {
    let mut line = String::new();
    timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    line
}

async fn read_smtp_reply<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> String {
    let mut full = String::new();
    loop {
        let line = read_line(reader).await;
        let done = line.len() >= 4 && line.as_bytes()[3] == b' ';
        full.push_str(&line);
        if done || line.len() < 4 {
            break;
        }
    }
    full
}

#[tokio::test]
async fn starttls_and_stls_deliver_and_retrieve() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = generate_cert(dir.path());
    let config = Config {
        data_dir: dir.path().join("data"),
        hostname: "mail.localhost".into(),
        bind: "127.0.0.1".into(),
        smtp_port: 0,
        submission_port: 0,
        pop3_port: 0,
        domains: vec!["localhost".into()],
        tls_cert: Some(cert),
        tls_key: Some(key),
        ..Config::default()
    };
    let store = Store::open(&config).unwrap();
    store.add_user("alice@localhost", "alice-secret").unwrap();
    let server = start(config).await.unwrap();

    let connector = tls_connector();
    let server_name = ServerName::try_from("localhost").unwrap();

    // SMTP STARTTLS, then deliver a local message.
    let smtp = TcpStream::connect(server.smtp_addr).await.unwrap();
    let mut smtp = BufReader::new(smtp);
    let banner = read_line(&mut smtp).await;
    assert!(banner.starts_with("220"), "{banner}");
    smtp.get_mut()
        .write_all(b"EHLO tester.localhost\r\n")
        .await
        .unwrap();
    let ehlo = read_smtp_reply(&mut smtp).await;
    assert!(ehlo.contains("STARTTLS"), "{ehlo}");
    smtp.get_mut().write_all(b"STARTTLS\r\n").await.unwrap();
    let ready = read_line(&mut smtp).await;
    assert!(ready.starts_with("220"), "{ready}");
    let tcp = smtp.into_inner();
    let tls = connector.connect(server_name.clone(), tcp).await.unwrap();
    let mut smtp = BufReader::new(tls);
    smtp.get_mut()
        .write_all(b"EHLO tester.localhost\r\n")
        .await
        .unwrap();
    let _ = read_smtp_reply(&mut smtp).await;
    smtp.get_mut()
        .write_all(b"MAIL FROM:<alice@localhost>\r\n")
        .await
        .unwrap();
    assert!(read_line(&mut smtp).await.starts_with("250"));
    smtp.get_mut()
        .write_all(b"RCPT TO:<alice@localhost>\r\n")
        .await
        .unwrap();
    assert!(read_line(&mut smtp).await.starts_with("250"));
    smtp.get_mut().write_all(b"DATA\r\n").await.unwrap();
    assert!(read_line(&mut smtp).await.starts_with("354"));
    smtp.get_mut()
        .write_all(b"Subject: tls-mail\r\n\r\ntls body\r\n.\r\n")
        .await
        .unwrap();
    assert!(read_line(&mut smtp).await.starts_with("250"));
    smtp.get_mut().write_all(b"QUIT\r\n").await.unwrap();

    // POP3 STLS, then retrieve the same message.
    let pop = TcpStream::connect(server.pop3_addr).await.unwrap();
    let mut pop = BufReader::new(pop);
    assert!(read_line(&mut pop).await.starts_with("+OK"));
    pop.get_mut().write_all(b"STLS\r\n").await.unwrap();
    assert!(read_line(&mut pop).await.starts_with("+OK"));
    let tcp = pop.into_inner();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    let mut pop = BufReader::new(tls);
    pop.get_mut()
        .write_all(b"USER alice@localhost\r\n")
        .await
        .unwrap();
    assert!(read_line(&mut pop).await.starts_with("+OK"));
    pop.get_mut()
        .write_all(b"PASS alice-secret\r\n")
        .await
        .unwrap();
    assert!(read_line(&mut pop).await.starts_with("+OK"));
    pop.get_mut().write_all(b"RETR 1\r\n").await.unwrap();
    assert!(read_line(&mut pop).await.starts_with("+OK"));
    let mut message = String::new();
    loop {
        let line = read_line(&mut pop).await;
        if line == ".\r\n" || line == ".\n" {
            break;
        }
        message.push_str(&line);
    }
    assert!(message.contains("Subject: tls-mail"), "{message}");
    assert!(message.contains("tls body"), "{message}");
    pop.get_mut().write_all(b"QUIT\r\n").await.unwrap();

    server.shutdown().await;
}
