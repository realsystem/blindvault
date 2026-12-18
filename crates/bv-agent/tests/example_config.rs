//! The shipped example must parse and validate with the real code.

use bv_agent::config::AgentConfig;

#[test]
fn agent_example_parses_and_validates() {
    let cfg: AgentConfig =
        toml::from_str(include_str!("../../../deploy/configs/agent.example.toml"))
            .expect("example must parse (deny_unknown_fields)");
    cfg.validate().expect("example must validate");
    assert!(cfg.require_tmpfs);
    assert_eq!(cfg.file_mode, 0o400);
    assert_eq!(cfg.secrets.len(), 1);
}
