//! The shipped example must parse and validate with the real code.

use bv_server::config::ServerConfig;

#[test]
fn server_example_parses_and_validates() {
    let text = include_str!("../../../deploy/configs/server.example.toml");
    let cfg: ServerConfig = toml::from_str(text).expect("example must parse (deny_unknown_fields)");
    let pinned = cfg.pinned().expect("example pins must be valid");
    assert_eq!(pinned.admin_keys.len(), 1);
    assert_eq!(pinned.admin_cert_fps.len(), 1);
}
