//! Shared end-to-end harness: a throw-away CA, a real in-process TLS 1.3 mTLS bv-server,
//! and real bv-admin / bv-agent code driving it.
#![allow(dead_code)]

use bv_admin::config::parse_hosts;
use bv_agent::config::AgentConfig;
use bv_crypto::adminfile::KdfCost;
use bv_crypto::{AdminSigner, HostKeyPair, Recipient};
use bv_proto::client::MtlsClient;
use bv_server::RunningServer;
use bv_server::config::ServerConfig;
use ed25519_dalek::VerifyingKey;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SerialNumber,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub fn write(path: &Path, data: &[u8], mode: u32) {
    std::fs::write(path, data).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[derive(Clone, Copy)]
pub enum Kind {
    Server,
    Client,
}

pub struct Leaf {
    pub cert_pem: String,
    pub key_pem: String,
    pub der: Vec<u8>,
}

impl Leaf {
    pub fn fingerprint_hex(&self) -> String {
        hex::encode(Sha256::digest(&self.der))
    }
}

/// A certificate authority that can issue leaves.
pub struct Pki {
    params: CertificateParams,
    key: KeyPair,
    pub pem: String,
}

impl Pki {
    pub fn new(cn: &str) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        Self { params, key, pem }
    }

    pub fn issue(&self, cn: &str, serial: u64, kind: Kind) -> Leaf {
        let sans = match kind {
            Kind::Server => vec!["127.0.0.1".to_string()],
            Kind::Client => vec![],
        };
        let mut p = CertificateParams::new(sans).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.serial_number = Some(SerialNumber::from(serial));
        p.is_ca = IsCa::NoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![match kind {
            Kind::Server => ExtendedKeyUsagePurpose::ServerAuth,
            Kind::Client => ExtendedKeyUsagePurpose::ClientAuth,
        }];
        let key = KeyPair::generate().unwrap();
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = p.signed_by(&key, &issuer).unwrap();
        Leaf {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            der: cert.der().to_vec(),
        }
    }
}

/// A host identity: blindvault key bundle plus its mTLS certificate.
pub struct Host {
    pub label: String,
    pub id: [u8; 32],
    pub id_hex: String,
    pub keys: HostKeyPair,
    pub recipient: Recipient,
    pub bundle: PathBuf,
    pub cert: PathBuf,
    pub tls_key: PathBuf,
    pub serial_hex: String,
    pub fingerprint_hex: String,
}

pub struct Env {
    pub dir: tempfile::TempDir,
    pub pki: Pki,
    pub ca_path: PathBuf,
    pub server: Option<RunningServer>,
    pub addr: SocketAddr,
    pub db_path: PathBuf,
    pub admin_signer: AdminSigner,
    pub admin_pub_hex: String,
    pub pinned: Vec<VerifyingKey>,
    /// The admin's mTLS identity. Its CN is also a host id so `rewrap` works.
    pub admin: Host,
    server_cert: PathBuf,
    server_key: PathBuf,
}

pub fn cheap_kdf() -> KdfCost {
    KdfCost {
        m_kib: 8,
        t_cost: 1,
        parallelism: 1,
    }
}

pub fn sid(n: u8) -> [u8; 32] {
    [n; 32]
}

impl Env {
    pub async fn start() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_path_buf();
        let pki = Pki::new("bv-test-ca");
        let ca_path = d.join("ca.pem");
        write(&ca_path, pki.pem.as_bytes(), 0o644);

        let server_leaf = pki.issue("bv-server", 1, Kind::Server);
        let (server_cert, server_key) = (d.join("server.pem"), d.join("server.key"));
        write(&server_cert, server_leaf.cert_pem.as_bytes(), 0o644);
        write(&server_key, server_leaf.key_pem.as_bytes(), 0o600);

        let (admin_key, admin_salt) = (d.join("admin.key"), d.join("admin.salt"));
        let init = bv_admin::init_admin(&admin_key, &admin_salt, None, cheap_kdf()).unwrap();
        let admin_signer = bv_admin::load_admin_key(&admin_key, None).unwrap();
        let pinned = vec![admin_signer.verifying_key()];

        let mut env = Env {
            admin: placeholder_host(),
            dir,
            pki,
            ca_path,
            server: None,
            addr: "127.0.0.1:0".parse().unwrap(),
            db_path: d.join("server.db"),
            admin_signer,
            admin_pub_hex: init.pubkey_hex,
            pinned,
            server_cert,
            server_key,
        };
        env.admin = env.host("admin-1", 1001);
        env.start_server("127.0.0.1:0".parse().unwrap()).await;
        env
    }

    /// (Re)start the server on `listen`, reusing the same database.
    pub async fn start_server(&mut self, listen: SocketAddr) {
        let cfg = ServerConfig {
            listen,
            db_path: self.db_path.clone(),
            tls_cert: self.server_cert.clone(),
            tls_key: self.server_key.clone(),
            client_ca: self.ca_path.clone(),
            admin_cert_fingerprints: vec![self.admin.fingerprint_hex.clone()],
            admin_ed25519_pubkeys: vec![self.admin_pub_hex.clone()],
            revoke_max_skew_secs: 300,
            max_connections: 64,
        };
        let server = bv_server::start(cfg).await.unwrap();
        self.addr = server.addr;
        self.server = Some(server);
    }

    pub async fn stop_server(&mut self) {
        if let Some(s) = self.server.take() {
            s.stop().await;
        }
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.addr)
    }

    /// Create a host: bv key bundle + CA-signed client certificate with CN = host id hex.
    pub fn host(&self, label: &str, serial: u64) -> Host {
        let d = self.dir.path();
        let bundle = d.join(format!("{label}.hostkey"));
        let pubf = d.join(format!("{label}.hostkey.pub"));
        let out = bv_admin::host_keygen(label, &bundle, &pubf).unwrap();
        let keys = bv_admin::load_host_key(&bundle).unwrap();
        let recipient = parse_hosts(&out.toml).unwrap().remove(0);
        let leaf = self.pki.issue(&out.host_id_hex, serial, Kind::Client);
        let (cert, tls_key) = (
            d.join(format!("{label}.pem")),
            d.join(format!("{label}.tls.key")),
        );
        write(&cert, leaf.cert_pem.as_bytes(), 0o644);
        write(&tls_key, leaf.key_pem.as_bytes(), 0o600);
        Host {
            label: label.to_string(),
            id: keys.host_id(),
            id_hex: out.host_id_hex,
            keys,
            recipient,
            bundle,
            cert,
            tls_key,
            serial_hex: format!("{serial:x}"),
            fingerprint_hex: leaf.fingerprint_hex(),
        }
    }

    pub fn client(&self, h: &Host) -> MtlsClient {
        MtlsClient::new(&self.url(), &self.ca_path, &h.cert, &h.tls_key).unwrap()
    }

    pub fn admin_client(&self) -> MtlsClient {
        self.client(&self.admin)
    }

    /// Seal and upload a version as the admin.
    pub async fn put(
        &self,
        id: [u8; 32],
        version: u64,
        epoch: u64,
        to: &[&Host],
        pt: &[u8],
    ) -> Result<(), String> {
        self.put_expiring(id, version, epoch, to, pt, None).await
    }

    pub async fn put_expiring(
        &self,
        id: [u8; 32],
        version: u64,
        epoch: u64,
        to: &[&Host],
        pt: &[u8],
        expires_in: Option<u64>,
    ) -> Result<(), String> {
        let recips: Vec<Recipient> = to.iter().map(|h| h.recipient.clone()).collect();
        bv_admin::put(
            &self.admin_client(),
            &self.admin_signer,
            &bv_admin::PutParams {
                secret_id: id,
                version,
                epoch,
                expires_in,
                recipients: &recips,
                plaintext: pt,
            },
        )
        .await
    }

    /// An agent config for `h` rendering the given secrets into a fresh output dir.
    pub fn agent_cfg(&self, h: &Host, secrets: &[([u8; 32], &str)]) -> (AgentConfig, PathBuf) {
        let out = self.dir.path().join(format!("out-{}", h.label));
        std::fs::create_dir_all(&out).unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = AgentConfig {
            server_url: self.url(),
            fallback_urls: vec![],
            ca_cert: self.ca_path.clone(),
            client_cert: h.cert.clone(),
            client_key: h.tls_key.clone(),
            host_id: h.id_hex.clone(),
            host_privkey_path: h.bundle.clone(),
            admin_pubkeys: vec![self.admin_pub_hex.clone()],
            output_dir: out.clone(),
            require_tmpfs: false,
            state_file: self.dir.path().join(format!("state-{}", h.label)),
            poll_interval_secs: 1,
            jitter_secs: 0,
            backoff_base_secs: 1,
            backoff_max_secs: 2,
            dummy_secret_id: None,
            file_mode: 0o400,
            secrets: secrets
                .iter()
                .map(|(id, f)| (hex::encode(id), (*f).to_string()))
                .collect::<BTreeMap<_, _>>(),
        };
        (cfg, out)
    }

    /// Direct database handle: models an attacker (or bug) with write access to the server's disk.
    pub fn db(&self) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(&self.db_path).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
        c
    }
}

fn placeholder_host() -> Host {
    let keys = HostKeyPair::generate([0; 32]).unwrap();
    Host {
        label: String::new(),
        id: [0; 32],
        id_hex: String::new(),
        recipient: keys.recipient(),
        keys,
        bundle: PathBuf::new(),
        cert: PathBuf::new(),
        tls_key: PathBuf::new(),
        serial_hex: String::new(),
        fingerprint_hex: String::new(),
    }
}
