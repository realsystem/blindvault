//! Regression tests for the issues found in the December 2026 code review.

mod common;

use bv_agent::{Agent, Outcome};
use common::*;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn poll_one(agent: &mut Agent) -> Outcome {
    agent.poll_once().await.results.remove(0).1
}

/// Every endpoint that takes a body must refuse an anonymous peer *before* waiting for that
/// body; otherwise anyone on the network can pin connection slots by never sending it.
#[tokio::test]
async fn anonymous_peer_is_refused_without_waiting_for_the_body() {
    let env = Env::start().await;
    let mut roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject;
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_slice(env.pki.pem.as_bytes()).unwrap())
        .unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(bv_proto::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    for (method, path) in [
        ("PUT", format!("/v1/admin/secrets/{}", "11".repeat(32))),
        ("POST", "/v1/admin/revoke".to_string()),
    ] {
        let tcp = tokio::net::TcpStream::connect(env.addr).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg.clone()))
            .connect("127.0.0.1".try_into().unwrap(), tcp)
            .await
            .unwrap();
        // Announce a body, then never send it.
        let head = format!("{method} {path} HTTP/1.1\r\nhost: x\r\ncontent-length: 1000\r\n\r\n");
        tls.write_all(head.as_bytes()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("{method} {path}: server waited for the body"))
            .unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 403"), "{method} {path}");
    }
}

/// `target_id` comes from the URL. A compromised host must not be able to store arbitrary
/// (large) text in the audit log: big rows make `verify-audit` exceed its response cap.
#[tokio::test]
async fn audit_target_is_never_attacker_controlled_text() {
    let env = Env::start().await;
    let web = env.host("web-1", 7);
    let c = env.client(&web);
    let r = c
        .put(&format!("/v1/admin/secrets/{}", "A".repeat(20_000)), vec![])
        .await
        .unwrap();
    assert_eq!(r.status, 403);
    let (longest, denied): (i64, i64) = env
        .db()
        .query_row(
            "SELECT max(length(target_id)), count(*) FROM audit_log WHERE status = 'DENIED'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(denied, 1, "the denial itself is still audited");
    assert!(longest <= 80, "target_id of {longest} characters stored");
}

/// The first `verify-audit --checkpoint` on a brand-new server sees an empty log.
#[tokio::test]
async fn checkpoint_taken_on_an_empty_log_stays_usable() {
    let env = Env::start().await;
    let cp = env.dir.path().join("cp");
    let c = env.admin_client();
    assert_eq!(
        bv_admin::verify_audit(&c, Some(&cp)).await.unwrap().last_id,
        0
    );
    let web = env.host("web-1", 7);
    env.put(sid(1), 1, 1, &[&web], b"x").await.unwrap();
    let r = bv_admin::verify_audit(&c, Some(&cp)).await.unwrap();
    assert_eq!(r.last_id, 1);
}

/// Using a checkpoint must not turn off detection of edits to rows at or before it.
#[tokio::test]
async fn checkpoint_run_still_detects_edits_to_older_rows() {
    for victim in [2, 4] {
        let env = Env::start().await;
        let web = env.host("web-1", 7);
        for v in 1..=4 {
            env.put(sid(1), v, 1, &[&web], b"x").await.unwrap();
        }
        let cp = env.dir.path().join("cp");
        let c = env.admin_client();
        bv_admin::verify_audit(&c, Some(&cp)).await.unwrap();
        env.db()
            .execute(
                "UPDATE audit_log SET actor = 'host:someone-else' WHERE id = ?1",
                [victim],
            )
            .unwrap();
        let r = bv_admin::verify_audit(&c, Some(&cp)).await;
        assert!(r.is_err(), "edit to row {victim} was not detected");
    }
}

/// If rollback protection cannot be persisted, nothing may be rendered.
#[tokio::test]
async fn nothing_is_rendered_when_rollback_state_cannot_be_saved() {
    let env = Env::start().await;
    let web = env.host("web-1", 7);
    env.put(sid(1), 1, 1, &[&web], b"one").await.unwrap();
    let (mut cfg, out) = env.agent_cfg(&web, &[(sid(1), "s")]);
    let state_dir = env.dir.path().join("not-there-yet");
    cfg.state_file = state_dir.join("state");
    let mut agent = Agent::new(cfg).unwrap();
    assert!(matches!(poll_one(&mut agent).await, Outcome::Rejected(_)));
    assert!(!out.join("s").exists(), "rendered without rollback state");
    std::fs::create_dir(&state_dir).unwrap();
    assert_eq!(poll_one(&mut agent).await, Outcome::Updated { version: 1 });
    assert_eq!(poll_one(&mut agent).await, Outcome::Unchanged);
}

/// A crash between saving state and writing the file must not leave the old value in place
/// forever: a fresh process re-renders once instead of trusting that the file is current.
#[tokio::test]
async fn restart_repairs_a_file_that_is_older_than_the_state() {
    let env = Env::start().await;
    let web = env.host("web-1", 7);
    env.put(sid(1), 1, 1, &[&web], b"one").await.unwrap();
    let (cfg, out) = env.agent_cfg(&web, &[(sid(1), "s")]);
    let mut agent = Agent::new(cfg.clone()).unwrap();
    poll_one(&mut agent).await;
    env.put(sid(1), 2, 1, &[&web], b"two").await.unwrap();
    std::fs::write(&cfg.state_file, format!("{} 2 1\n", hex::encode(sid(1)))).unwrap();
    let mut agent = Agent::new(cfg).unwrap();
    assert_eq!(poll_one(&mut agent).await, Outcome::Updated { version: 2 });
    assert_eq!(std::fs::read(out.join("s")).unwrap(), b"two");
}

/// Rewrapping an expired secret would "succeed" while every agent refuses the result.
#[tokio::test]
async fn rewrap_refuses_an_expired_secret() {
    let env = Env::start().await;
    let web = env.host("web-1", 7);
    env.put_expiring(sid(1), 1, 1, &[&env.admin, &web], b"x", Some(1))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let r = bv_admin::rewrap(
        &env.admin_client(),
        &env.admin_signer,
        &bv_admin::RewrapParams {
            secret_id: sid(1),
            host: &env.admin.keys,
            pinned: &env.pinned,
            directory: &[env.admin.recipient.clone(), web.recipient.clone()],
            add: &[],
            remove: &[],
        },
    )
    .await;
    assert!(r.unwrap_err().contains("expired"));
}
