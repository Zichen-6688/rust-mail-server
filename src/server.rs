use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info};

use crate::config::Config;
use crate::error::{Result, YoujuError};
use crate::pop3::handle_pop3_connection;
use crate::smtp::{handle_smtp_connection, SmtpMode};
use crate::store::Store;
use crate::tls::load_acceptor;

pub struct ServerCtx {
    pub config: Config,
    pub store: Store,
}

pub struct BoundServer {
    pub smtp_addr: SocketAddr,
    pub submission_addr: SocketAddr,
    pub pop3_addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl BoundServer {
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

pub async fn start(config: Config) -> Result<BoundServer> {
    let store = Store::open(&config)?;
    let tls = if config.tls_enabled() {
        let cert = config.tls_cert.as_ref().unwrap();
        let key = config.tls_key.as_ref().unwrap();
        Some(load_acceptor(cert, key)?)
    } else {
        None
    };

    let smtp_listener = bind(&config.bind, config.smtp_port, "SMTP").await?;
    let submission_listener = bind(&config.bind, config.submission_port, "submission").await?;
    let pop3_listener = bind(&config.bind, config.pop3_port, "POP3").await?;

    let smtp_addr = smtp_listener.local_addr()?;
    let submission_addr = submission_listener.local_addr()?;
    let pop3_addr = pop3_listener.local_addr()?;

    info!(%smtp_addr, "SMTP inbound listening");
    info!(%submission_addr, "SMTP submission listening");
    info!(%pop3_addr, "POP3 listening");
    if tls.is_some() {
        info!("TLS enabled (STARTTLS / STLS)");
    } else {
        info!("TLS disabled; traffic is plaintext. Bind stays on the configured address.");
    }

    let ctx = Arc::new(ServerCtx { config, store });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let tasks = vec![
        tokio::spawn(accept_smtp(
            smtp_listener,
            ctx.clone(),
            SmtpMode::Inbound,
            tls.clone(),
            shutdown_rx.clone(),
        )),
        tokio::spawn(accept_smtp(
            submission_listener,
            ctx.clone(),
            SmtpMode::Submission,
            tls.clone(),
            shutdown_rx.clone(),
        )),
        tokio::spawn(accept_pop3(pop3_listener, ctx, tls, shutdown_rx)),
    ];

    Ok(BoundServer {
        smtp_addr,
        submission_addr,
        pop3_addr,
        shutdown: shutdown_tx,
        tasks,
    })
}

pub async fn serve_forever(config: Config) -> Result<()> {
    let server = start(config).await?;
    tokio::signal::ctrl_c()
        .await
        .map_err(|e| YoujuError::msg(format!("failed to listen for Ctrl-C: {e}")))?;
    info!("shutting down");
    server.shutdown().await;
    Ok(())
}

async fn bind(bind: &str, port: u16, label: &str) -> Result<TcpListener> {
    let addr = format!("{bind}:{port}");
    TcpListener::bind(&addr)
        .await
        .map_err(|e| YoujuError::msg(format!("failed to bind {label} on {addr}: {e}")))
}

async fn accept_smtp(
    listener: TcpListener,
    ctx: Arc<ServerCtx>,
    mode: SmtpMode,
    tls: Option<TlsAcceptor>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let ctx = ctx.clone();
                        let tls = tls.clone();
                        tokio::spawn(async move {
                            let _ = stream.set_nodelay(true);
                            info!(%peer, ?mode, "SMTP connection");
                            handle_smtp_connection(stream, ctx, mode, tls).await;
                        });
                    }
                    Err(err) => error!(error = %err, "SMTP accept failed"),
                }
            }
        }
    }
}

async fn accept_pop3(
    listener: TcpListener,
    ctx: Arc<ServerCtx>,
    tls: Option<TlsAcceptor>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let ctx = ctx.clone();
                        let tls = tls.clone();
                        tokio::spawn(async move {
                            let _ = stream.set_nodelay(true);
                            info!(%peer, "POP3 connection");
                            handle_pop3_connection(stream, ctx, tls).await;
                        });
                    }
                    Err(err) => error!(error = %err, "POP3 accept failed"),
                }
            }
        }
    }
}
