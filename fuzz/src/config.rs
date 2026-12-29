//! The config file: from the operator, not the network, but a reload must never stop the server.

use cmx_core::config::{Config, SecretsFile, reload};

pub fn run(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // The secrets file is TOML too, with password hashes.
    if let Ok(secrets) = SecretsFile::parse(text) {
        assert!(secrets.changed(&secrets).is_empty());
    }
    let config = match Config::parse(text) {
        Ok(c) => c,
        Err(e) => {
            let _ = e.to_string();
            return;
        }
    };
    config.warnings(|_| None);
    config.warnings(|_| Some("short".to_owned()));
    // `check-config` prints it: a config again, and the same one.
    let shown = config.to_effective_toml().expect("can be shown");
    let again = Config::parse(&shown).unwrap_or_else(|e| panic!("{e}\n{shown}"));
    assert_eq!(config, again);
    Config::parse(&config.to_printable_toml().expect("can be shown")).expect("a config");
    let plan = reload::plan(&config, &again).expect("same config");
    assert_eq!(plan.changes, [], "nothing changed");
}
