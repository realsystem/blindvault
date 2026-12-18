//! The shipped examples must parse and validate with the real code.

use bv_admin::config::{AdminConfig, parse_hosts};

#[test]
fn admin_and_hosts_examples_parse() {
    let cfg: AdminConfig =
        toml::from_str(include_str!("../../../deploy/configs/admin.example.toml"))
            .expect("admin example must parse");
    assert_eq!(cfg.pinned_keys().expect("valid pinned key").len(), 1);
    let hosts = parse_hosts(include_str!("../../../deploy/configs/hosts.example.toml"))
        .expect("hosts example must validate (real ML-KEM + X25519 key sizes)");
    assert_eq!(hosts.len(), 1);
}
