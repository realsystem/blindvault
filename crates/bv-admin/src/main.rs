//! `bv-admin` binary.
#![forbid(unsafe_code)]

use bv_admin::config::{AdminConfig, load_hosts};
use bv_admin::{
    PutParams, RewrapParams, admin_key_needs_passphrase, get, host_keygen, init_admin,
    load_admin_key, load_host_key, parse_duration, put, read_plaintext, resolve_secret_id, revoke,
    rewrap, verify_audit,
};
use bv_crypto::adminfile::KdfCost;
use bv_crypto::parse_host_id;
use bv_proto::client::MtlsClient;
use bv_proto::expiry::CertExpiry;
use bv_proto::fsutil::{read_private_file, write_new_private};
use clap::{Parser, Subcommand};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

/// blindvault admin tool. Plaintext is only ever read from --file or stdin.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    /// Path to admin.toml.
    #[arg(long, global = true, default_value = "/etc/blindvault/admin.toml")]
    config: PathBuf,
    /// File containing the admin-key passphrase (otherwise prompted on the terminal).
    #[arg(long, global = true)]
    passphrase_file: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Generate the admin signing key and the secret-id salt.
    InitAdmin {
        /// Where to write the admin key (mode 0600, never overwritten).
        #[arg(long)]
        out: PathBuf,
        /// Where to write the id salt (default: <out>.idsalt).
        #[arg(long)]
        salt_out: Option<PathBuf>,
        /// Store the key unencrypted (protected by file mode only).
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Generate a host key pair and print its hosts.toml block.
    HostKeygen {
        /// Host label (hashed) or 64-hex id. The client cert CN must be the resulting hex id.
        #[arg(long)]
        host_id: String,
        /// Private key output (mode 0600); the public block goes to <out>.pub.
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the opaque id for a secret name (needed for the agent's `[secrets]` map).
    SecretId {
        /// The secret's name.
        #[arg(long)]
        name: String,
    },
    /// Encrypt a secret to the listed hosts and upload it.
    Put {
        /// 64-hex id or a name (needs id_salt_file).
        #[arg(long)]
        secret_id: String,
        /// Must be higher than any version already stored.
        #[arg(long)]
        version: u64,
        /// Key epoch; must not decrease.
        #[arg(long)]
        epoch: u64,
        /// hosts.toml with the recipients.
        #[arg(long)]
        recipients: PathBuf,
        /// Read the secret from this file instead of stdin.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Lifetime, e.g. 3600, 12h, 30d.
        #[arg(long)]
        expires_in: Option<String>,
    },
    /// Add/remove recipients by uploading a new version (needs a recipient identity).
    Rewrap {
        /// 64-hex id or a name.
        #[arg(long)]
        secret_id: String,
        /// Private bundle of a current recipient (the admin cert CN must be its host id).
        #[arg(long)]
        host_privkey: PathBuf,
        /// Host to add (repeatable).
        #[arg(long)]
        add: Vec<String>,
        /// Host to remove (repeatable).
        #[arg(long)]
        remove: Vec<String>,
        /// hosts.toml directory of known recipients.
        #[arg(long)]
        recipients: PathBuf,
    },
    /// Revoke a client certificate or a host.
    Revoke {
        /// Certificate serial (hex).
        #[arg(long, conflicts_with = "host_id")]
        cert_serial: Option<String>,
        /// Host label or 64-hex id.
        #[arg(long)]
        host_id: Option<String>,
        /// Why (recorded in the audit log).
        #[arg(long)]
        reason: String,
    },
    /// Fetch, verify and decrypt a secret as a host.
    Get {
        /// 64-hex id or a name.
        #[arg(long)]
        secret_id: String,
        /// Host private bundle.
        #[arg(long)]
        host_privkey: PathBuf,
        /// Write here (mode 0600) instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Allow printing the secret to a terminal.
        #[arg(long)]
        allow_tty: bool,
        /// mTLS cert to fetch with (default: config client_cert; must be the host's).
        #[arg(long, requires = "client_key")]
        client_cert: Option<PathBuf>,
        /// mTLS key to fetch with.
        #[arg(long, requires = "client_cert")]
        client_key: Option<PathBuf>,
    },
    /// Download and verify the audit log hash chain.
    VerifyAudit {
        /// Server URL (default: server_url from the config).
        #[arg(long)]
        server: Option<String>,
        /// Anchor file; enables detection of tail truncation and full rewrites.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
}

fn passphrase(file: Option<&Path>, prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Some(f) = file {
        let raw = read_private_file(f).map_err(|e| format!("{}: {e}", f.display()))?;
        let end = raw
            .iter()
            .rposition(|b| *b != b'\n' && *b != b'\r')
            .map_or(0, |i| i + 1);
        return Ok(Zeroizing::new(raw[..end].to_vec()));
    }
    let p = Zeroizing::new(
        rpassword::prompt_password(prompt).map_err(|e| format!("cannot read passphrase: {e}"))?,
    );
    Ok(Zeroizing::new(p.as_bytes().to_vec()))
}

fn client(
    cfg: &AdminConfig,
    url: Option<&str>,
    cert: Option<&Path>,
    key: Option<&Path>,
) -> Result<MtlsClient, String> {
    let cert = cert.unwrap_or(&cfg.client_cert);
    for (what, path) in [("client_cert", cert), ("ca_cert", cfg.ca_cert.as_path())] {
        let expiry = CertExpiry::load(what, path).map_err(|e| e.to_string())?;
        if let Some(w) = expiry.warning(bv_proto::now_unix()) {
            eprintln!("warning: {w}");
        }
    }
    MtlsClient::new(
        url.unwrap_or(&cfg.server_url),
        &cfg.ca_cert,
        cert,
        key.unwrap_or(&cfg.client_key),
    )
    .map_err(|e| e.to_string())
}

fn signer(cfg: &AdminConfig, pass_file: Option<&Path>) -> Result<bv_crypto::AdminSigner, String> {
    let path = cfg
        .admin_key
        .as_ref()
        .ok_or("admin_key is not set in the config")?;
    if admin_key_needs_passphrase(path)? {
        let p = passphrase(pass_file, "Admin key passphrase: ")?;
        load_admin_key(path, Some(&p))
    } else {
        load_admin_key(path, None)
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let pf = cli.passphrase_file.as_deref();
    match cli.cmd {
        Cmd::InitAdmin {
            out,
            salt_out,
            no_passphrase,
        } => {
            let salt_out =
                salt_out.unwrap_or_else(|| PathBuf::from(format!("{}.idsalt", out.display())));
            let pass = if no_passphrase {
                None
            } else {
                let p = passphrase(pf, "New admin key passphrase: ")?;
                if pf.is_none() && *p != *passphrase(None, "Repeat passphrase: ")? {
                    return Err("passphrases differ".into());
                }
                if p.is_empty() {
                    return Err("empty passphrase; use --no-passphrase if that is intended".into());
                }
                Some(p)
            };
            let r = init_admin(
                &out,
                &salt_out,
                pass.as_deref().map(Vec::as_slice),
                KdfCost::default(),
            )?;
            println!("admin key written to {}", out.display());
            println!("id salt written to  {}", salt_out.display());
            println!(
                "admin_ed25519_pubkeys entry (server.toml / admin_pubkeys): \"{}\"",
                r.pubkey_hex
            );
            println!(
                "key fingerprint (envelope created_by): {}",
                r.fingerprint_hex
            );
            if no_passphrase {
                eprintln!(
                    "warning: the key is stored unencrypted; protect it with file mode and disk encryption"
                );
            }
        }
        Cmd::HostKeygen { host_id, out } => {
            let pub_out = PathBuf::from(format!("{}.pub", out.display()));
            let r = host_keygen(&host_id, &out, &pub_out)?;
            println!("private key: {} (mode 0600)", out.display());
            println!("public block: {}", pub_out.display());
            println!(
                "host id (client certificate CN must be exactly this): {}\n",
                r.host_id_hex
            );
            print!("{}", r.toml);
        }
        Cmd::SecretId { name } => {
            let cfg = AdminConfig::load(&cli.config)?;
            println!(
                "{}",
                hex::encode(resolve_secret_id(&name, || cfg.id_salt())?)
            );
        }
        Cmd::Put {
            secret_id,
            version,
            epoch,
            recipients,
            file,
            expires_in,
        } => {
            let cfg = AdminConfig::load(&cli.config)?;
            let id = resolve_secret_id(&secret_id, || cfg.id_salt())?;
            let recips = load_hosts(&recipients)?;
            let expires = expires_in.as_deref().map(parse_duration).transpose()?;
            let plaintext = read_plaintext(file.as_deref())?;
            let signer = signer(&cfg, pf)?;
            let c = client(&cfg, None, None, None)?;
            put(
                &c,
                &signer,
                &PutParams {
                    secret_id: id,
                    version,
                    epoch,
                    expires_in: expires,
                    recipients: &recips,
                    plaintext: &plaintext,
                },
            )
            .await?;
            println!(
                "stored {} version {version} for {} recipient(s)",
                hex::encode(id),
                recips.len()
            );
        }
        Cmd::Rewrap {
            secret_id,
            host_privkey,
            add,
            remove,
            recipients,
        } => {
            let cfg = AdminConfig::load(&cli.config)?;
            let id = resolve_secret_id(&secret_id, || cfg.id_salt())?;
            let pinned = cfg.pinned_keys()?;
            let host = load_host_key(&host_privkey)?;
            let dir = load_hosts(&recipients)?;
            let add: Vec<_> = add.iter().map(|h| parse_host_id(h)).collect();
            let remove: Vec<_> = remove.iter().map(|h| parse_host_id(h)).collect();
            let signer = signer(&cfg, pf)?;
            let c = client(&cfg, None, None, None)?;
            let r = rewrap(
                &c,
                &signer,
                &RewrapParams {
                    secret_id: id,
                    host: &host,
                    pinned: &pinned,
                    directory: &dir,
                    add: &add,
                    remove: &remove,
                },
            )
            .await?;
            println!(
                "uploaded version {} (epoch {}) for {} recipient(s)",
                r.version,
                r.epoch,
                r.recipients.len()
            );
            if !remove.is_empty() {
                eprintln!(
                    "note: removed hosts may already have read earlier versions; rotate the underlying secret too"
                );
            }
        }
        Cmd::Revoke {
            cert_serial,
            host_id,
            reason,
        } => {
            let cfg = AdminConfig::load(&cli.config)?;
            let signer = signer(&cfg, pf)?;
            let c = client(&cfg, None, None, None)?;
            revoke(&c, &signer, cert_serial, host_id.as_deref(), &reason).await?;
            println!("revoked");
        }
        Cmd::Get {
            secret_id,
            host_privkey,
            out,
            allow_tty,
            client_cert,
            client_key,
        } => {
            let cfg = AdminConfig::load(&cli.config)?;
            let id = resolve_secret_id(&secret_id, || cfg.id_salt())?;
            let pinned = cfg.pinned_keys()?;
            let host = load_host_key(&host_privkey)?;
            if out.is_none() && std::io::stdout().is_terminal() && !allow_tty {
                return Err(
                    "refusing to print a secret to a terminal; use --out or --allow-tty".into(),
                );
            }
            let c = client(&cfg, None, client_cert.as_deref(), client_key.as_deref())?;
            let pt = get(&c, &pinned, &host, &id).await?;
            match out {
                Some(p) => write_new_private(&p, &pt, 0o600)
                    .map_err(|e| format!("{}: {e}", p.display()))?,
                None => std::io::stdout()
                    .write_all(&pt)
                    .map_err(|e| e.to_string())?,
            }
        }
        Cmd::VerifyAudit { server, checkpoint } => {
            let cfg = AdminConfig::load(&cli.config)?;
            let c = client(&cfg, server.as_deref(), None, None)?;
            let r = verify_audit(&c, checkpoint.as_deref()).await?;
            println!(
                "audit chain OK: {} entries verified, {} new",
                r.last_id, r.checked
            );
            if let (false, Some(cp)) = (r.anchored, &checkpoint) {
                eprintln!(
                    "note: checkpoint created at {}; later runs will use it to detect truncation and rewrites. Keep it off the server.",
                    cp.display()
                );
            } else if !r.anchored {
                eprintln!(
                    "note: no checkpoint was used; truncation of the newest entries is not detectable. Use --checkpoint."
                );
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = bv_mem::disable_core_dumps();
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
