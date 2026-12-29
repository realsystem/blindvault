//! # bv-server
//!
//! An **untrusted** store for blindvault envelopes. It holds only ciphertext and public
//! metadata, authenticates every caller with mutual TLS 1.3, enforces revocation, and keeps
//! a hash-chained audit log. It cannot read, forge or silently roll back secrets: agents
//! verify admin signatures and version monotonicity themselves.
#![forbid(unsafe_code)]

pub mod app;
pub mod config;
pub mod db;
pub mod identity;

use axum::body::Body;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use bv_proto::fsutil::read_private_file;
use config::ServerConfig;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use identity::{Peer, PeerIdentity};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::server::WebPkiClientVerifier;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Whole request, including receiving the body: a stalled upload must not hold a connection slot.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Pause after a failed `accept` (e.g. out of file descriptors) instead of spinning.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Build the TLS 1.3-only server config with mandatory-if-presented mTLS.
///
/// Clients without a certificate may complete the handshake (so `/healthz` works), but every
/// other route answers them 403. A certificate from the wrong CA fails the handshake.
fn tls_config(cfg: &ServerConfig) -> Result<rustls::ServerConfig, String> {
    let e = |what: &str, err: &dyn std::fmt::Display| format!("{what}: {err}");
    let provider = bv_proto::tls::provider();

    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cfg.tls_cert)
        .map_err(|x| e("tls_cert", &x))?
        .collect::<Result<_, _>>()
        .map_err(|x| e("tls_cert", &x))?;
    let key_bytes = read_private_file(&cfg.tls_key).map_err(|x| e("tls_key", &x))?;
    let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|x| e("tls_key", &x))?;

    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(&cfg.client_ca).map_err(|x| e("client_ca", &x))? {
        roots
            .add(c.map_err(|x| e("client_ca", &x))?)
            .map_err(|x| e("client_ca", &x))?;
    }
    if roots.is_empty() {
        return Err("client_ca contains no certificates".into());
    }
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .allow_unauthenticated()
            .build()
            .map_err(|x| e("client verifier", &x))?;

    let mut sc = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|x| e("tls versions", &x))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|x| e("server certificate", &x))?;
    sc.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(sc)
}

/// A running server. Dropping it without [`RunningServer::stop`] leaves it running.
#[derive(Debug)]
pub struct RunningServer {
    /// The bound address (useful when `listen` used port 0).
    pub addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    join: JoinHandle<()>,
}

impl RunningServer {
    /// Stop accepting, close every open connection, and wait for shutdown.
    pub async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = self.join.await;
    }
}

/// Bind and start serving in the background.
///
/// # Errors
/// Configuration, TLS, database or bind errors, as text.
pub async fn start(cfg: ServerConfig) -> Result<RunningServer, String> {
    let pinned = cfg.pinned()?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_config(&cfg)?));
    let db = db::Db::open(&cfg.db_path)?;
    let state = app::AppState::new(db, pinned, cfg.revoke_max_skew_secs).await?;
    let router = app::router(state);

    let listener = TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| format!("bind {}: {e}", cfg.listen))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let permits = Arc::new(Semaphore::new(cfg.max_connections));
    let (tx, mut rx) = oneshot::channel::<()>();

    let join = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    while conns.try_join_next().is_some() {}
                    let tcp = match accepted {
                        Ok((tcp, _)) => tcp,
                        Err(e) => {
                            tracing::warn!(error = %e, "accept failed");
                            tokio::time::sleep(ACCEPT_BACKOFF).await;
                            continue;
                        }
                    };
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        continue; // over the connection limit: drop
                    };
                    let (acceptor, router) = (acceptor.clone(), router.clone());
                    conns.spawn(async move {
                        let _permit = permit;
                        let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await else {
                            return;
                        };
                        let ident = tls
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|c| c.first())
                            .and_then(|c| PeerIdentity::from_der(c));
                        let peer = Peer(ident);
                        let svc = service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                            req.extensions_mut().insert(peer.clone());
                            let router = router.clone();
                            async move {
                                let handled = router.oneshot(req.map(Body::new));
                                Ok::<_, Infallible>(
                                    match tokio::time::timeout(REQUEST_TIMEOUT, handled).await {
                                        Ok(Ok(resp)) => resp,
                                        Ok(Err(e)) => match e {},
                                        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
                                    },
                                )
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .timer(TokioTimer::new())
                            .header_read_timeout(HEADER_TIMEOUT)
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            }
        }
        // Dropping the JoinSet aborts every in-flight connection.
        conns.abort_all();
    });

    Ok(RunningServer {
        addr,
        shutdown: Some(tx),
        join,
    })
}
