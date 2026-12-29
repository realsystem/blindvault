//! Reference HTTPS client: **TLS 1.3 only**, mutual TLS, pinned CA, bounded responses.
//!
//! Used by `bv-agent` and `bv-admin`. It never follows redirects, only speaks
//! `https://`, and caps response size and time.

use crate::error::{Error, Result};
use crate::fsutil::read_private_file;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use std::path::Path;
use std::time::Duration;

/// Largest response body accepted (envelopes are < 256 KiB; audit pages are bounded).
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// An HTTP response (status + body only; headers are never exposed).
#[derive(Debug)]
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Response body.
    pub body: Vec<u8>,
}

/// mTLS HTTPS client bound to one server.
#[derive(Debug, Clone)]
pub struct MtlsClient {
    base: String,
    inner: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

fn transport(msg: impl std::fmt::Display) -> Error {
    Error::Transport(msg.to_string())
}

/// Like [`transport`], including the causes. hyper's own message is only "client error
/// (Connect)", which hides whether it was a refused connection or a rejected certificate.
fn transport_chain(e: &dyn std::error::Error) -> Error {
    let mut msg = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        msg.push_str(": ");
        msg.push_str(&c.to_string());
        cause = c.source();
    }
    Error::Transport(msg)
}

impl MtlsClient {
    /// Build a client.
    ///
    /// `ca_pem` is the CA that signed the server certificate (the only trust anchor;
    /// system roots are NOT used). `client_key_pem` must be mode 0600/0400.
    ///
    /// # Errors
    /// [`Error::Transport`] for a non-`https://` URL or unusable certificates/keys;
    /// [`Error::InsecurePermissions`] for a loose key file.
    pub fn new(
        base_url: &str,
        ca_pem: &Path,
        client_cert_pem: &Path,
        client_key_pem: &Path,
    ) -> Result<Self> {
        if !base_url.starts_with("https://") {
            return Err(transport("server_url must start with https://"));
        }
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(ca_pem).map_err(transport)? {
            roots.add(cert.map_err(transport)?).map_err(transport)?;
        }
        if roots.is_empty() {
            return Err(transport("no CA certificates found in ca_cert"));
        }
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(client_cert_pem)
            .map_err(transport)?
            .collect::<std::result::Result<_, _>>()
            .map_err(transport)?;
        let key_bytes = read_private_file(client_key_pem)?;
        let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(transport)?;

        let cfg = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(transport)?
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .map_err(transport)?;

        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(cfg)
            .https_only()
            .enable_http1()
            .build();
        let inner = Client::builder(TokioExecutor::new()).build(connector);
        Ok(Self {
            base: base_url.trim_end_matches('/').to_string(),
            inner,
        })
    }

    async fn send(&self, method: Method, path: &str, body: Vec<u8>) -> Result<Response> {
        let req = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base))
            .header("content-type", "application/cbor")
            .body(Full::new(Bytes::from(body)))
            .map_err(transport)?;
        let fut = async {
            let resp = self
                .inner
                .request(req)
                .await
                .map_err(|e| transport_chain(&e))?;
            let status = resp.status().as_u16();
            let collected = Limited::new(resp.into_body(), MAX_RESPONSE)
                .collect()
                .await
                .map_err(|_| transport("response body too large or interrupted"))?;
            Ok(Response {
                status,
                body: collected.to_bytes().to_vec(),
            })
        };
        tokio::time::timeout(REQUEST_TIMEOUT, fut)
            .await
            .map_err(|_| transport("request timed out"))?
    }

    /// `GET path`.
    ///
    /// # Errors
    /// [`Error::Transport`].
    pub async fn get(&self, path: &str) -> Result<Response> {
        self.send(Method::GET, path, Vec::new()).await
    }

    /// `PUT path` with a CBOR body.
    ///
    /// # Errors
    /// [`Error::Transport`].
    pub async fn put(&self, path: &str, body: Vec<u8>) -> Result<Response> {
        self.send(Method::PUT, path, body).await
    }

    /// `POST path` with a CBOR body.
    ///
    /// # Errors
    /// [`Error::Transport`].
    pub async fn post(&self, path: &str, body: Vec<u8>) -> Result<Response> {
        self.send(Method::POST, path, body).await
    }
}
