//! End-to-end tests: real TLS 1.3 mTLS bv-server, real bv-admin operations, real bv-agent.

mod common;

use bv_agent::{Agent, Outcome};
use bv_crypto::audit::entry_hash;
use bv_crypto::{AdminSigner, SealParams, seal, sign_revoke};
use bv_proto::canonical::{from_cbor, to_cbor};
use bv_proto::{AuditPage, RevokeRequest, now_unix};
use common::*;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// --------------------------------------------------------------------- helpers

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

async fn poll(agent: &mut Agent) -> Vec<Outcome> {
    agent
        .poll_once()
        .await
        .results
        .into_iter()
        .map(|(_, o)| o)
        .collect()
}

fn assert_rejected(o: &Outcome, needle: &str) {
    match o {
        Outcome::Rejected(m) => assert!(
            m.contains(needle),
            "rejection {m:?} does not mention {needle:?}"
        ),
        other => panic!("expected Rejected({needle:?}), got {other:?}"),
    }
}

/// HTTP/1.1 GET over TLS 1.3 **without** a client certificate.
async fn raw_get(env: &Env, path: &str) -> (Option<rustls::ProtocolVersion>, String) {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(&env.ca_path).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder_with_provider(bv_proto::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(env.addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let version = tls.get_ref().1.protocol_version();
    tls.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await; // an abrupt close after the response is fine
    (version, String::from_utf8_lossy(&buf).into_owned())
}

async fn audit_page(env: &Env) -> AuditPage {
    let r = env
        .admin_client()
        .get("/v1/admin/audit?after_id=0&limit=1000")
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    from_cbor(&r.body).unwrap()
}

// ------------------------------------------------------------ transport & auth

#[tokio::test]
async fn healthz_is_open_but_everything_else_requires_a_client_cert() {
    let env = Env::start().await;
    let id = hex::encode(sid(1));

    let (ver, resp) = raw_get(&env, "/healthz").await;
    assert_eq!(
        ver,
        Some(rustls::ProtocolVersion::TLSv1_3),
        "must negotiate TLS 1.3"
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(
        resp.ends_with("\r\n\r\n"),
        "healthz body must be empty: {resp:?}"
    );
    assert!(
        !resp.to_ascii_lowercase().contains("\r\nserver:"),
        "no server banner: {resp:?}"
    );

    for path in [format!("/v1/secrets/{id}"), "/v1/admin/audit".to_string()] {
        let (_, resp) = raw_get(&env, &path).await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{path}: {resp}");
    }
}

#[tokio::test]
async fn client_cert_from_the_wrong_ca_cannot_connect() {
    let env = Env::start().await;
    let rogue = Pki::new("rogue-ca");
    let h = env.host("web-1", 2001);
    let leaf = rogue.issue(&h.id_hex, 77, Kind::Client);
    let (c, k) = (
        env.dir.path().join("rogue.pem"),
        env.dir.path().join("rogue.key"),
    );
    write(&c, leaf.cert_pem.as_bytes(), 0o644);
    write(&k, leaf.key_pem.as_bytes(), 0o600);
    let client = bv_proto::client::MtlsClient::new(&env.url(), &env.ca_path, &c, &k).unwrap();
    // Even the open endpoint is unreachable: the handshake itself is refused.
    assert!(client.get("/healthz").await.is_err());
    // A legitimate client still works.
    assert_eq!(env.client(&h).get("/healthz").await.unwrap().status, 200);
}

#[tokio::test]
async fn client_refuses_a_server_from_an_unknown_ca() {
    let env = Env::start().await;
    let h = env.host("web-1", 2001);
    let other = Pki::new("other-ca");
    let p = env.dir.path().join("other-ca.pem");
    write(&p, other.pem.as_bytes(), 0o644);
    let c = bv_proto::client::MtlsClient::new(&env.url(), &p, &h.cert, &h.tls_key).unwrap();
    assert!(c.get("/healthz").await.is_err());
    // https only.
    assert!(
        bv_proto::client::MtlsClient::new("http://127.0.0.1:1", &env.ca_path, &h.cert, &h.tls_key)
            .is_err()
    );
}

#[tokio::test]
async fn non_admin_certificate_gets_403_on_every_admin_route() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    let c = env.client(&web);
    let id = hex::encode(sid(1));
    assert_eq!(c.get("/v1/admin/audit").await.unwrap().status, 403);
    assert_eq!(
        c.put(&format!("/v1/admin/secrets/{id}"), vec![])
            .await
            .unwrap()
            .status,
        403
    );
    assert_eq!(
        c.post("/v1/admin/revoke", vec![]).await.unwrap().status,
        403
    );
    // The attempts are audited as denials.
    let page = audit_page(&env).await;
    assert_eq!(page.entries.len(), 3);
    assert!(
        page.entries
            .iter()
            .all(|e| e.action == "ACCESS_DENIED" && e.status == "DENIED")
    );
}

// ------------------------------------------------------- happy path & agent

#[tokio::test]
async fn authorized_host_fetches_verifies_and_decrypts_to_0400_file() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    let id = sid(1);
    env.put(id, 1, 1, &[&web], b"hunter2").await.unwrap();

    let (cfg, out) = env.agent_cfg(&web, &[(id, "db-password")]);
    let mut agent = Agent::new(cfg).unwrap();
    assert_eq!(
        poll(&mut agent).await,
        vec![Outcome::Updated { version: 1 }]
    );

    let f = out.join("db-password");
    assert_eq!(std::fs::read(&f).unwrap(), b"hunter2");
    assert_eq!(mode(&f), 0o400);
    let names: Vec<_> = std::fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        names,
        vec![std::ffi::OsString::from("db-password")],
        "no temp files left behind"
    );

    // Idempotent: nothing is rewritten while the version is unchanged...
    let before = std::fs::metadata(&f).unwrap().modified().unwrap();
    assert_eq!(poll(&mut agent).await, vec![Outcome::Unchanged]);
    assert_eq!(std::fs::metadata(&f).unwrap().modified().unwrap(), before);
    // ...but a deleted file is restored.
    std::fs::remove_file(&f).unwrap();
    assert_eq!(
        poll(&mut agent).await,
        vec![Outcome::Updated { version: 1 }]
    );
    assert_eq!(std::fs::read(&f).unwrap(), b"hunter2");

    // A new version replaces it atomically.
    env.put(id, 2, 1, &[&web], b"correct horse").await.unwrap();
    assert_eq!(
        poll(&mut agent).await,
        vec![Outcome::Updated { version: 2 }]
    );
    assert_eq!(std::fs::read(&f).unwrap(), b"correct horse");
    assert_eq!(mode(&f), 0o400);
}

#[tokio::test]
async fn largest_and_empty_secrets_work_end_to_end() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    let big: Vec<u8> = (0..65_532u32).map(|i| (i % 251) as u8).collect();
    env.put(sid(1), 1, 1, &[&web], &big).await.unwrap();
    env.put(sid(2), 1, 1, &[&web], b"").await.unwrap();
    assert!(
        env.put(sid(3), 1, 1, &[&web], &vec![0u8; 65_533])
            .await
            .is_err()
    );
    let (cfg, out) = env.agent_cfg(&web, &[(sid(1), "big"), (sid(2), "empty")]);
    let mut agent = Agent::new(cfg).unwrap();
    assert!(agent.poll_once().await.all_ok());
    assert_eq!(std::fs::read(out.join("big")).unwrap(), big);
    assert_eq!(std::fs::read(out.join("empty")).unwrap(), b"");
}

#[tokio::test]
async fn non_recipient_is_indistinguishable_from_missing() {
    let env = Env::start().await;
    let (web, db) = (env.host("web-1", 2001), env.host("db-1", 2002));
    env.put(sid(1), 1, 1, &[&web], b"web only").await.unwrap();
    let (cfg, out) = env.agent_cfg(&db, &[(sid(1), "exists"), (sid(2), "missing")]);
    let mut agent = Agent::new(cfg).unwrap();
    let r = poll(&mut agent).await;
    assert_eq!(
        r,
        vec![Outcome::Unavailable(404), Outcome::Unavailable(404)]
    );
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
    // The server still records the difference for the admin.
    let page = audit_page(&env).await;
    assert!(
        page.entries
            .iter()
            .any(|e| e.action == "ACCESS_DENIED" && e.actor == format!("host:{}", db.id_hex))
    );
    assert!(
        page.entries
            .iter()
            .any(|e| e.action == "GET_SECRET" && e.status == "NOT_FOUND")
    );
}

#[tokio::test]
async fn dummy_fetches_are_sent_and_do_not_disturb_real_secrets() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    env.put(sid(1), 1, 1, &[&web], b"v").await.unwrap();
    let (mut cfg, out) = env.agent_cfg(&web, &[(sid(1), "s")]);
    cfg.dummy_secret_id = Some(hex::encode(sid(0xEE)));
    let mut agent = Agent::new(cfg).unwrap();
    for _ in 0..3 {
        assert!(agent.poll_once().await.all_ok());
    }
    assert_eq!(std::fs::read(out.join("s")).unwrap(), b"v");
    let page = audit_page(&env).await;
    let dummies = page
        .entries
        .iter()
        .filter(|e| e.target_id == hex::encode(sid(0xEE)) && e.status == "NOT_FOUND")
        .count();
    assert_eq!(dummies, 3, "one dummy request per poll");
}

#[tokio::test]
async fn expired_envelopes_are_not_delivered() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    env.put_expiring(sid(1), 1, 1, &[&web], b"short lived", Some(1))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let (cfg, out) = env.agent_cfg(&web, &[(sid(1), "s")]);
    let mut agent = Agent::new(cfg).unwrap();
    assert_rejected(&poll(&mut agent).await[0], "expired");
    assert!(!out.join("s").exists());
}

// ------------------------------------------------- hostile / faulty server

#[tokio::test]
async fn agent_rejects_rollback_even_if_the_server_serves_an_older_version() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    let id = sid(1);
    env.put(id, 1, 1, &[&web], b"old").await.unwrap();
    env.put(id, 2, 1, &[&web], b"new").await.unwrap();
    let (cfg, out) = env.agent_cfg(&web, &[(id, "s")]);
    let mut agent = Agent::new(cfg.clone()).unwrap();
    assert_eq!(
        poll(&mut agent).await,
        vec![Outcome::Updated { version: 2 }]
    );

    // The server's disk is tampered with so that the latest row is the old, validly signed v1.
    env.db()
        .execute("DELETE FROM envelopes WHERE version = 2", [])
        .unwrap();
    assert_rejected(&poll(&mut agent).await[0], "rollback");
    assert_eq!(
        std::fs::read(out.join("s")).unwrap(),
        b"new",
        "existing file untouched"
    );

    // The protection survives an agent restart (state is persisted).
    let mut restarted = Agent::new(cfg).unwrap();
    assert_rejected(&poll(&mut restarted).await[0], "rollback");
    assert_eq!(std::fs::read(out.join("s")).unwrap(), b"new");
}

#[tokio::test]
async fn agent_rejects_epoch_rollback() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    let id = sid(1);
    env.put(id, 1, 5, &[&web], b"epoch5").await.unwrap();
    let (cfg, out) = env.agent_cfg(&web, &[(id, "s")]);
    let mut agent = Agent::new(cfg).unwrap();
    assert_eq!(
        poll(&mut agent).await,
        vec![Outcome::Updated { version: 1 }]
    );
    // A newer version in an older epoch can only be injected by bypassing the server's check.
    let admin_signer = &env.admin_signer;
    let recips = [web.recipient.clone()];
    let env2 = seal(
        &SealParams {
            secret_id: id,
            version: 2,
            epoch: 4,
            created_at: now_unix(),
            expires_at: 0,
            recipients: &recips,
            plaintext: b"x",
        },
        admin_signer,
    )
    .unwrap();
    env.db()
        .execute(
            "INSERT INTO envelopes (secret_id, version, epoch, expires_at, bucket_size, envelope, created_at) VALUES (?1,2,4,0,4096,?2,0)",
            rusqlite::params![id.as_slice(), to_cbor(&env2).unwrap()],
        )
        .unwrap();
    assert_rejected(&poll(&mut agent).await[0], "epoch");
    assert_eq!(std::fs::read(out.join("s")).unwrap(), b"epoch5");
}

#[tokio::test]
async fn agent_rejects_tampered_ciphertext_and_forged_signatures() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    env.put(sid(1), 1, 1, &[&web], b"secret").await.unwrap();
    let db = env.db();
    let mut blob: Vec<u8> = db
        .query_row("SELECT envelope FROM envelopes", [], |r| r.get(0))
        .unwrap();
    let mid = blob.len() / 2;
    blob[mid] ^= 1;
    db.execute("UPDATE envelopes SET envelope = ?1", [blob])
        .unwrap();

    let (cfg, out) = env.agent_cfg(&web, &[(sid(1), "s")]);
    let mut agent = Agent::new(cfg).unwrap();
    assert_rejected(&poll(&mut agent).await[0], "verification");
    assert!(!out.join("s").exists());
}

#[tokio::test]
async fn agent_rejects_an_envelope_for_a_different_secret() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    env.put(sid(1), 1, 1, &[&web], b"A's value").await.unwrap();
    // A malicious server answers requests for secret B with A's (validly signed) envelope.
    env.db()
        .execute("UPDATE envelopes SET secret_id = ?1", [sid(2).as_slice()])
        .unwrap();
    let (cfg, out) = env.agent_cfg(&web, &[(sid(2), "b")]);
    let mut agent = Agent::new(cfg).unwrap();
    assert_rejected(&poll(&mut agent).await[0], "different secret");
    assert!(!out.join("b").exists());
}

#[tokio::test]
async fn agent_ignores_envelopes_signed_by_an_unpinned_key() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    // The server (or someone with its DB) plants an envelope signed by the attacker's own key.
    let attacker = AdminSigner::generate().unwrap();
    let recips = [web.recipient.clone()];
    let forged = seal(
        &SealParams {
            secret_id: sid(1),
            version: 1,
            epoch: 1,
            created_at: now_unix(),
            expires_at: 0,
            recipients: &recips,
            plaintext: b"evil",
        },
        &attacker,
    )
    .unwrap();
    env.db()
        .execute(
            "INSERT INTO envelopes (secret_id, version, epoch, expires_at, bucket_size, envelope, created_at) VALUES (?1,1,1,0,4096,?2,0)",
            rusqlite::params![sid(1).as_slice(), to_cbor(&forged).unwrap()],
        )
        .unwrap();
    let (cfg, out) = env.agent_cfg(&web, &[(sid(1), "s")]);
    let mut agent = Agent::new(cfg).unwrap();
    assert_rejected(&poll(&mut agent).await[0], "verification");
    assert!(!out.join("s").exists());
}

#[tokio::test]
async fn agent_keeps_the_rendered_file_when_the_server_goes_away() {
    let mut env = Env::start().await;
    let web = env.host("web-1", 2001);
    env.put(sid(1), 1, 1, &[&web], b"keep me").await.unwrap();
    let (cfg, out) = env.agent_cfg(&web, &[(sid(1), "s")]);
    let mut agent = Agent::new(cfg).unwrap();
    assert!(agent.poll_once().await.all_ok());

    let addr = env.addr;
    env.stop_server().await;
    let report = agent.poll_once().await;
    assert!(report.unreachable(), "{report:?}");
    assert_eq!(std::fs::read(out.join("s")).unwrap(), b"keep me");

    // And it recovers when the server returns.
    env.start_server(addr).await;
    env.put(sid(1), 2, 1, &[&web], b"back").await.unwrap();
    assert_eq!(
        poll(&mut agent).await,
        vec![Outcome::Updated { version: 2 }]
    );
    assert_eq!(std::fs::read(out.join("s")).unwrap(), b"back");
}

#[tokio::test]
async fn run_loop_renders_survives_an_outage_and_stops_on_shutdown() {
    let mut env = Env::start().await;
    let web = env.host("web-1", 2001);
    env.put(sid(1), 1, 1, &[&web], b"looped").await.unwrap();
    let (cfg, out) = env.agent_cfg(&web, &[(sid(1), "s")]);
    let agent = Agent::new(cfg).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(agent.run(async move {
        let _ = rx.await;
    }));
    for _ in 0..50 {
        if out.join("s").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(std::fs::read(out.join("s")).unwrap(), b"looped");

    env.stop_server().await;
    tokio::time::sleep(Duration::from_millis(2500)).await; // several failed polls and backoffs
    assert_eq!(std::fs::read(out.join("s")).unwrap(), b"looped");

    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("agent must stop promptly")
        .unwrap();
}

// ------------------------------------------------- versioning & admin routes

#[tokio::test]
async fn put_with_equal_or_lower_version_or_older_epoch_is_a_conflict() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    let id = sid(1);
    env.put(id, 1, 1, &[&web], b"a").await.unwrap();
    for (v, e) in [(1, 1), (1, 2)] {
        let err = env.put(id, v, e, &[&web], b"b").await.unwrap_err();
        assert!(err.contains("conflict"), "v{v} e{e}: {err}");
    }
    env.put(id, 3, 1, &[&web], b"c").await.unwrap();
    assert!(
        env.put(id, 2, 1, &[&web], b"d")
            .await
            .unwrap_err()
            .contains("conflict")
    );
    assert!(
        env.put(id, 4, 0, &[&web], b"e")
            .await
            .unwrap_err()
            .contains("conflict"),
        "epoch must not decrease"
    );
    let n: i64 = env
        .db()
        .query_row("SELECT COUNT(*) FROM envelopes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 2, "rejected versions are not stored");
    // The raw HTTP status is 409.
    let recips = [web.recipient.clone()];
    let e = seal(
        &SealParams {
            secret_id: id,
            version: 3,
            epoch: 1,
            created_at: 0,
            expires_at: 0,
            recipients: &recips,
            plaintext: b"x",
        },
        &env.admin_signer,
    )
    .unwrap();
    let r = env
        .admin_client()
        .put(
            &format!("/v1/admin/secrets/{}", hex::encode(id)),
            to_cbor(&e).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 409);
}

#[tokio::test]
async fn put_validation() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    let c = env.admin_client();
    let recips = [web.recipient.clone()];
    let sealed = |id, signer: &AdminSigner| {
        to_cbor(
            &seal(
                &SealParams {
                    secret_id: id,
                    version: 1,
                    epoch: 1,
                    created_at: 0,
                    expires_at: 0,
                    recipients: &recips,
                    plaintext: b"x",
                },
                signer,
            )
            .unwrap(),
        )
        .unwrap()
    };
    let path = |id: [u8; 32]| format!("/v1/admin/secrets/{}", hex::encode(id));
    // Path id differs from the header id.
    assert_eq!(
        c.put(&path(sid(9)), sealed(sid(1), &env.admin_signer))
            .await
            .unwrap()
            .status,
        400
    );
    // Garbage and oversize bodies.
    assert_eq!(
        c.put(&path(sid(1)), vec![1, 2, 3]).await.unwrap().status,
        400
    );
    assert_eq!(
        c.put(&path(sid(1)), vec![0; 300 * 1024])
            .await
            .unwrap()
            .status,
        413
    );
    // Signed by a key that is not pinned.
    let attacker = AdminSigner::generate().unwrap();
    assert_eq!(
        c.put(&path(sid(1)), sealed(sid(1), &attacker))
            .await
            .unwrap()
            .status,
        403
    );
    let err = bv_admin::put(
        &c,
        &attacker,
        &bv_admin::PutParams {
            secret_id: sid(1),
            version: 1,
            epoch: 1,
            expires_in: None,
            recipients: &recips,
            plaintext: b"x",
        },
    )
    .await
    .unwrap_err();
    assert!(err.contains("denied"), "{err}");
    // Nothing was stored by any of that.
    let n: i64 = env
        .db()
        .query_row("SELECT COUNT(*) FROM envelopes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
    // Malformed id on the read path is just "not found".
    assert_eq!(
        env.client(&web)
            .get("/v1/secrets/not-hex")
            .await
            .unwrap()
            .status,
        404
    );
}

// ----------------------------------------------------------------- revocation

#[tokio::test]
async fn revoking_a_cert_serial_blocks_the_next_request_and_survives_restart() {
    let mut env = Env::start().await;
    let web = env.host("web-1", 2001);
    env.put(sid(1), 1, 1, &[&web], b"v").await.unwrap();
    let path = format!("/v1/secrets/{}", hex::encode(sid(1)));
    let c = env.client(&web);
    assert_eq!(c.get(&path).await.unwrap().status, 200);

    bv_admin::revoke(
        &env.admin_client(),
        &env.admin_signer,
        Some(web.serial_hex.clone()),
        None,
        "laptop stolen",
    )
    .await
    .unwrap();
    assert_eq!(
        c.get(&path).await.unwrap().status,
        403,
        "next request must be refused"
    );
    let (cfg, _) = env.agent_cfg(&web, &[(sid(1), "s")]);
    assert_eq!(
        poll(&mut Agent::new(cfg).unwrap()).await,
        vec![Outcome::Unavailable(403)]
    );

    // Loaded from SQLite at startup.
    let addr = env.addr;
    env.stop_server().await;
    env.start_server(addr).await;
    assert_eq!(env.client(&web).get(&path).await.unwrap().status, 403);

    let page = audit_page(&env).await;
    assert!(
        page.entries
            .iter()
            .any(|e| e.action == "REVOKE" && e.status == "OK")
    );
    // A different, unrevoked host is unaffected.
    let db = env.host("db-1", 2002);
    env.put(sid(2), 1, 1, &[&db], b"w").await.unwrap();
    assert_eq!(
        env.client(&db)
            .get(&format!("/v1/secrets/{}", hex::encode(sid(2))))
            .await
            .unwrap()
            .status,
        200
    );
}

#[tokio::test]
async fn revoking_a_host_id_blocks_every_certificate_of_that_host() {
    let env = Env::start().await;
    let db = env.host("db-1", 2002);
    env.put(sid(1), 1, 1, &[&db], b"v").await.unwrap();
    let path = format!("/v1/secrets/{}", hex::encode(sid(1)));
    assert_eq!(env.client(&db).get(&path).await.unwrap().status, 200);
    bv_admin::revoke(
        &env.admin_client(),
        &env.admin_signer,
        None,
        Some("db-1"),
        "decommissioned",
    )
    .await
    .unwrap();
    assert_eq!(env.client(&db).get(&path).await.unwrap().status, 403);
}

#[tokio::test]
async fn revoke_requests_are_validated() {
    let env = Env::start().await;
    let c = env.admin_client();
    let now = now_unix();
    let req =
        |serial: Option<&str>, host: Option<&str>, reason: &str, ts: u64, signer: &AdminSigner| {
            let r = RevokeRequest {
                cert_serial: serial.map(String::from),
                host_id: host.map(String::from),
                reason: reason.into(),
                timestamp: ts,
                signer: signer.fingerprint(),
            };
            to_cbor(&sign_revoke(r, signer).unwrap()).unwrap()
        };
    let s = &env.admin_signer;
    let post = |b: Vec<u8>| {
        let c = c.clone();
        async move { c.post("/v1/admin/revoke", b).await.unwrap().status }
    };
    assert_eq!(post(req(Some("abc"), None, "ok", now, s)).await, 204);
    assert_eq!(
        post(req(Some("abc"), None, "ok", now - 10_000, s)).await,
        400,
        "stale timestamp (replay)"
    );
    assert_eq!(
        post(req(Some("abc"), None, "ok", now + 10_000, s)).await,
        400,
        "future timestamp"
    );
    assert_eq!(
        post(req(Some("zz!"), None, "ok", now, s)).await,
        400,
        "bad serial"
    );
    assert_eq!(
        post(req(None, Some("short"), "ok", now, s)).await,
        400,
        "bad host id"
    );
    assert_eq!(post(req(None, None, "ok", now, s)).await, 400, "no target");
    assert_eq!(
        post(req(Some("abc"), None, "", now, s)).await,
        400,
        "empty reason"
    );
    assert_eq!(
        post(req(Some("abc"), None, &"x".repeat(300), now, s)).await,
        400,
        "reason too long"
    );
    let attacker = AdminSigner::generate().unwrap();
    assert_eq!(
        post(req(Some("abc"), None, "ok", now, &attacker)).await,
        403,
        "unpinned signer"
    );
    assert_eq!(post(vec![9, 9]).await, 400);
    let n: i64 = env
        .db()
        .query_row("SELECT COUNT(*) FROM revocations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1, "only the one valid request was stored");
}

// -------------------------------------------------------------------- rewrap

#[tokio::test]
async fn rewrap_changes_recipients_with_a_fresh_version_and_epoch() {
    let env = Env::start().await;
    let (web, db) = (env.host("web-1", 2001), env.host("db-1", 2002));
    let id = sid(1);
    let directory = vec![
        env.admin.recipient.clone(),
        web.recipient.clone(),
        db.recipient.clone(),
    ];
    env.put(id, 1, 1, &[&env.admin, &web], b"rotating")
        .await
        .unwrap();

    let (cfg, out) = env.agent_cfg(&web, &[(id, "s")]);
    let mut web_agent = Agent::new(cfg).unwrap();
    assert_eq!(
        poll(&mut web_agent).await,
        vec![Outcome::Updated { version: 1 }]
    );

    let admin_client = env.admin_client();
    let r = rewrap(&admin_client, &env, &id, &directory, &[db.id], &[web.id])
        .await
        .unwrap();
    assert_eq!((r.version, r.epoch, r.recipients.len()), (2, 2, 2));

    // db-1 can now read it; web-1 can no longer fetch, and keeps what it had.
    let got = bv_admin::get(&env.client(&db), &env.pinned, &db.keys, &id)
        .await
        .unwrap();
    assert_eq!(&**got, b"rotating");
    assert!(
        bv_admin::get(&env.client(&web), &env.pinned, &web.keys, &id)
            .await
            .is_err()
    );
    assert_eq!(poll(&mut web_agent).await, vec![Outcome::Unavailable(404)]);
    assert_eq!(std::fs::read(out.join("s")).unwrap(), b"rotating");

    // Misuse is refused.
    let bad_remove = rewrap(&admin_client, &env, &id, &directory, &[], &[web.id]).await;
    assert!(bad_remove.unwrap_err().contains("not a current recipient"));
    let remove_all = rewrap(
        &admin_client,
        &env,
        &id,
        &directory,
        &[],
        &[env.admin.id, db.id],
    )
    .await;
    assert!(remove_all.unwrap_err().contains("every recipient"));
    let unknown = rewrap(&admin_client, &env, &id, &directory[..2], &[db.id], &[]).await;
    assert!(unknown.unwrap_err().contains("not in the recipients file"));
}

#[tokio::test]
async fn admin_get_verifies_and_rejects_wrong_pins() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    env.put(sid(1), 1, 1, &[&web], b"hello").await.unwrap();
    let c = env.client(&web);
    assert_eq!(
        &**bv_admin::get(&c, &env.pinned, &web.keys, &sid(1))
            .await
            .unwrap(),
        b"hello"
    );
    let other = AdminSigner::generate().unwrap().verifying_key();
    assert!(
        bv_admin::get(&c, &[other], &web.keys, &sid(1))
            .await
            .is_err()
    );
    assert!(
        bv_admin::get(&c, &env.pinned, &web.keys, &sid(2))
            .await
            .is_err()
    );
}

// ------------------------------------------------------------------ audit log

async fn generate_traffic(env: &Env) -> (Host, Host) {
    let (web, db) = (env.host("web-1", 2001), env.host("db-1", 2002));
    env.put(sid(1), 1, 1, &[&web], b"v").await.unwrap(); // PUT OK
    let (cfg, _) = env.agent_cfg(&web, &[(sid(1), "s")]);
    poll(&mut Agent::new(cfg).unwrap()).await; // GET OK
    let (cfg, _) = env.agent_cfg(&db, &[(sid(1), "s")]);
    poll(&mut Agent::new(cfg).unwrap()).await; // ACCESS_DENIED
    assert!(env.put(sid(1), 1, 1, &[&web], b"v").await.is_err()); // PUT CONFLICT
    (web, db)
}

#[tokio::test]
async fn verify_audit_passes_against_the_real_servers_log_and_extends_via_checkpoint() {
    let env = Env::start().await;
    let (web, _) = generate_traffic(&env).await;
    let page = audit_page(&env).await;
    let kinds: Vec<_> = page
        .entries
        .iter()
        .map(|e| (e.action.as_str(), e.status.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("PUT_SECRET", "OK"),
            ("GET_SECRET", "OK"),
            ("ACCESS_DENIED", "DENIED"),
            ("PUT_SECRET", "CONFLICT")
        ]
    );
    assert_eq!(page.entries[0].prev_hash, [0; 32]);

    let c = env.admin_client();
    let r = bv_admin::verify_audit(&c, None).await.unwrap();
    assert_eq!((r.checked, r.last_id, r.anchored), (4, 4, false));

    let cp = env.dir.path().join("audit.checkpoint");
    let r1 = bv_admin::verify_audit(&c, Some(&cp)).await.unwrap();
    assert!(!r1.anchored && r1.checked == 4);
    let (cfg, _) = env.agent_cfg(&web, &[(sid(1), "s2")]);
    let mut a = Agent::new(cfg).unwrap();
    poll(&mut a).await;
    poll(&mut a).await;
    let r2 = bv_admin::verify_audit(&c, Some(&cp)).await.unwrap();
    assert!(r2.anchored);
    assert_eq!((r2.checked, r2.last_id), (2, 6));
    // Nothing new: still fine.
    let r3 = bv_admin::verify_audit(&c, Some(&cp)).await.unwrap();
    assert_eq!((r3.checked, r3.last_id), (0, 6));
}

#[tokio::test]
async fn verify_audit_detects_modified_and_deleted_rows() {
    let env = Env::start().await;
    generate_traffic(&env).await;
    let c = env.admin_client();
    bv_admin::verify_audit(&c, None).await.unwrap();

    env.db()
        .execute("UPDATE audit_log SET status = 'OK' WHERE id = 3", [])
        .unwrap();
    let e = bv_admin::verify_audit(&c, None).await.unwrap_err();
    assert!(e.contains("chain broken"), "{e}");

    env.db()
        .execute("UPDATE audit_log SET status = 'DENIED' WHERE id = 3", [])
        .unwrap(); // restore
    bv_admin::verify_audit(&c, None).await.unwrap();
    env.db()
        .execute("DELETE FROM audit_log WHERE id = 2", [])
        .unwrap();
    let e = bv_admin::verify_audit(&c, None).await.unwrap_err();
    assert!(e.contains("chain broken"), "{e}");
}

#[tokio::test]
async fn checkpoint_detects_tail_truncation_and_a_consistent_rewrite() {
    // Tail truncation: invisible without a checkpoint, caught with one.
    let env = Env::start().await;
    generate_traffic(&env).await;
    let c = env.admin_client();
    let cp = env.dir.path().join("cp");
    bv_admin::verify_audit(&c, Some(&cp)).await.unwrap();
    env.db()
        .execute("DELETE FROM audit_log WHERE id = 4", [])
        .unwrap();
    assert!(
        bv_admin::verify_audit(&c, None).await.is_ok(),
        "documented limitation without a checkpoint"
    );
    let e = bv_admin::verify_audit(&c, Some(&cp)).await.unwrap_err();
    assert!(e.contains("shorter"), "{e}");

    // A complete, internally consistent rewrite (attacker recomputes every hash).
    let env = Env::start().await;
    generate_traffic(&env).await;
    let c = env.admin_client();
    let cp = env.dir.path().join("cp");
    bv_admin::verify_audit(&c, Some(&cp)).await.unwrap();
    {
        let db = env.db();
        let rows: Vec<(i64, i64, String, String, String, String)> = db
            .prepare(
                "SELECT id, timestamp, actor, action, target_id, status FROM audit_log ORDER BY id",
            )
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let mut prev = [0u8; 32];
        for (id, ts, actor, action, target, status) in rows {
            let status = if id == 3 { "OK".to_string() } else { status }; // hide the denied access
            let h = entry_hash(&prev, ts as u64, &actor, &action, &target, &status);
            db.execute(
                "UPDATE audit_log SET status=?1, prev_hash=?2, entry_hash=?3 WHERE id=?4",
                rusqlite::params![status, prev.as_slice(), h.as_slice(), id],
            )
            .unwrap();
            prev = h;
        }
    }
    assert!(
        bv_admin::verify_audit(&c, None).await.is_ok(),
        "a consistent rewrite verifies without an anchor"
    );
    let e = bv_admin::verify_audit(&c, Some(&cp)).await.unwrap_err();
    assert!(e.contains("altered") || e.contains("rewritten"), "{e}");
}

// --------------------------------------------------------- agent hardening

#[tokio::test]
async fn agent_refuses_unsafe_configuration() {
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    let (good, out) = env.agent_cfg(&web, &[(sid(1), "s")]);
    assert!(Agent::new(good.clone()).is_ok());

    // Group/world-readable host key bundle.
    std::fs::set_permissions(&web.bundle, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Agent::new(good.clone()).is_err());
    std::fs::set_permissions(&web.bundle, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Group/world-readable mTLS key.
    std::fs::set_permissions(&web.tls_key, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(Agent::new(good.clone()).is_err());
    std::fs::set_permissions(&web.tls_key, std::fs::Permissions::from_mode(0o600)).unwrap();

    // host_id that does not match the key bundle.
    let mut bad = good.clone();
    bad.host_id = "someone-else".into();
    assert!(Agent::new(bad).unwrap_err().contains("host_id"));

    // Output directory that is not memory-backed.
    let mut bad = good.clone();
    // macOS has no /proc, and the agent treats no directory there as memory-backed.
    if cfg!(target_os = "linux") {
        bad.output_dir = "/proc".into();
    }
    bad.require_tmpfs = true;
    assert!(Agent::new(bad).unwrap_err().contains("tmpfs"));

    // Output directory that is a symlink, or world-writable.
    let link = env.dir.path().join("link");
    std::os::unix::fs::symlink(&out, &link).unwrap();
    let mut bad = good.clone();
    bad.output_dir = link;
    assert!(Agent::new(bad).is_err());
    let open = env.dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let mut bad = good.clone();
    bad.output_dir = open;
    assert!(Agent::new(bad).is_err());

    // Corrupt rollback state must not silently reset protection.
    std::fs::write(&good.state_file, "garbage").unwrap();
    assert!(Agent::new(good).is_err());
}

#[tokio::test]
async fn agent_renders_into_real_tmpfs_when_required() {
    if !Path::new("/dev/shm").is_dir() {
        return;
    }
    let env = Env::start().await;
    let web = env.host("web-1", 2001);
    env.put(sid(1), 1, 1, &[&web], b"in ram").await.unwrap();
    let (mut cfg, _) = env.agent_cfg(&web, &[(sid(1), "s")]);
    let shm = tempfile::Builder::new()
        .prefix("bv-test-")
        .tempdir_in("/dev/shm")
        .unwrap();
    cfg.output_dir = shm.path().to_path_buf();
    cfg.require_tmpfs = true;
    let mut agent = Agent::new(cfg).expect("/dev/shm is tmpfs");
    assert_eq!(
        poll(&mut agent).await,
        vec![Outcome::Updated { version: 1 }]
    );
    assert_eq!(std::fs::read(shm.path().join("s")).unwrap(), b"in ram");
    assert_eq!(mode(&shm.path().join("s")), 0o400);
}

/// Convenience wrapper over [`bv_admin::rewrap`] using the harness admin identity.
async fn rewrap(
    c: &bv_proto::client::MtlsClient,
    env: &Env,
    id: &[u8; 32],
    directory: &[bv_crypto::Recipient],
    add: &[[u8; 32]],
    remove: &[[u8; 32]],
) -> Result<bv_admin::RewrapOut, String> {
    bv_admin::rewrap(
        c,
        &env.admin_signer,
        &bv_admin::RewrapParams {
            secret_id: *id,
            host: &env.admin.keys,
            pinned: &env.pinned,
            directory,
            add,
            remove,
        },
    )
    .await
}
