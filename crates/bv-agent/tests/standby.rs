//! Agents use a standby server when the primary is down, without trusting it any more.

mod common;

use bv_agent::{Agent, Outcome};
use common::*;
use std::path::Path;
use std::process::Command;

/// A URL on which nothing listens.
const DEAD: &str = "https://127.0.0.1:1";

async fn poll(agent: &mut Agent) -> Vec<Outcome> {
    let r = agent.poll_once().await.results;
    r.into_iter().map(|(_, o)| o).collect()
}

#[tokio::test]
async fn standby_serves_every_secret_when_the_primary_is_down() {
    let env = Env::start().await;
    let web = env.host("web-1", 7);
    for n in 1..=3 {
        env.put(sid(n), 1, 1, &[&web], &[n]).await.unwrap();
    }
    let (mut cfg, out) = env.agent_cfg(&web, &[(sid(1), "a"), (sid(2), "b"), (sid(3), "c")]);
    cfg.server_url = DEAD.into();
    let mut alone = Agent::new(cfg.clone()).unwrap();
    assert!(
        poll(&mut alone)
            .await
            .iter()
            .all(|o| matches!(o, Outcome::Unreachable(_)))
    );
    cfg.fallback_urls = vec![DEAD.into(), env.url()];
    let mut agent = Agent::new(cfg).unwrap();
    assert_eq!(
        poll(&mut agent).await,
        vec![Outcome::Updated { version: 1 }; 3]
    );
    assert_eq!(std::fs::read(out.join("b")).unwrap(), [2]);
}

/// A refusal is an answer. Otherwise a stale standby would undo a revocation.
#[tokio::test]
async fn refusal_by_the_primary_is_final() {
    let (primary, standby) = (Env::start().await, Env::start().await);
    let web = primary.host("web-1", 7);
    let (mut cfg, _) = primary.agent_cfg(&web, &[(sid(1), "a")]);
    // The other CA would not be accepted, so a contact with this standby would be "unreachable".
    cfg.fallback_urls = vec![standby.url()];
    let mut agent = Agent::new(cfg).unwrap();
    assert_eq!(poll(&mut agent).await, [Outcome::Unavailable(404)]);
}

fn import(snapshot: &Path, db: &Path) -> (bool, String) {
    script("bv-import", snapshot, db)
}

fn script(name: &str, from: &Path, to: &Path) -> (bool, String) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/standby")
        .join(name);
    let o = Command::new("sh")
        .arg(script)
        .args([from, to])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    (o.status.success(), text)
}

/// `bv-import` copies envelopes and revocations, keeps the standby's own audit chain intact,
/// never removes anything, and works while the standby is running.
#[tokio::test]
async fn import_replicates_into_a_running_standby() {
    if Command::new("sqlite3").arg("--version").output().is_err() {
        assert!(std::env::var_os("CI").is_none(), "CI must have sqlite3");
        eprintln!("skipped: no sqlite3");
        return;
    }
    let mut env = Env::start().await;
    let (web, old) = (env.host("web-1", 7), env.host("old", 8));
    env.put(sid(1), 1, 1, &[&web], b"one").await.unwrap();
    env.put(sid(1), 2, 1, &[&web], b"two").await.unwrap();
    bv_admin::revoke(
        &env.admin_client(),
        &env.admin_signer,
        Some(old.serial_hex.clone()),
        None,
        "test",
    )
    .await
    .unwrap();
    let snapshot = env.dir.path().join("snapshot.db");
    let (ok, text) = script("bv-snapshot", &env.db_path, &snapshot);
    assert!(ok, "{text}");
    // Byte 18 of the header: 1 = rollback journal, 2 = WAL (unreadable without write access).
    assert_eq!(std::fs::read(&snapshot).unwrap()[18], 1);

    // Same identity and CA, empty database: the standby.
    env.stop_server().await;
    env.db_path = env.dir.path().join("standby.db");
    env.start_server("127.0.0.1:0".parse().unwrap()).await;
    let (cfg, out) = env.agent_cfg(&web, &[(sid(1), "s")]);
    let mut agent = Agent::new(cfg).unwrap();
    assert_eq!(poll(&mut agent).await, [Outcome::Unavailable(404)]);

    let (ok, text) = import(&snapshot, &env.db_path);
    assert!(ok, "{text}");
    assert!(text.contains("envelopes=2 revocations=1"), "{text}");
    assert_eq!(poll(&mut agent).await, [Outcome::Updated { version: 2 }]);
    assert_eq!(std::fs::read(out.join("s")).unwrap(), b"two");
    let (ok, text) = import(&snapshot, &env.db_path);
    assert!(ok && text.contains("envelopes=0 revocations=0"), "{text}");

    // Revocations apply after a restart, and the standby's own log still verifies.
    let addr = env.addr;
    env.stop_server().await;
    env.start_server(addr).await;
    let r = env
        .client(&old)
        .get(&format!("/v1/secrets/{}", hex(1)))
        .await;
    assert_eq!(r.unwrap().status, 403);
    bv_admin::verify_audit(&env.admin_client(), None)
        .await
        .unwrap();

    // A damaged or missing snapshot changes nothing.
    std::fs::write(&snapshot, b"not a database").unwrap();
    assert!(!import(&snapshot, &env.db_path).0);
    assert!(!import(Path::new("/nonexistent"), &env.db_path).0);
}

fn hex(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}
