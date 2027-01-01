//! The `Authorization` header of a listener, with the lookup of its user: a login finds the user whose
//! name was sent, and nobody else, and every name that the config takes can log in.

use std::sync::LazyLock;

use cmx_core::config::Config;
use cmx_core::config::access::name_problem;
use cmx_icy::auth::{basic, parse_basic};

const NAMES: [&str; 4] = ["ana", "front desk", "ăîșț", "a=b"];

static CONFIG: LazyLock<Config> = LazyLock::new(|| {
    let users: String = NAMES.iter().map(|n| format!("{n:?} = \"PW\"\n")).collect();
    let text = format!(
        "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/p\"\naccess = \"private\"\nauth = [\"basic\"]\n[mount.basic.users]\n{users}"
    );
    Config::parse(&text).expect("a config")
});

fn found(user: &[u8]) -> Option<&'static str> {
    let name = std::str::from_utf8(user).ok()?;
    CONFIG.mounts[0]
        .users()
        .map(|(n, _)| n)
        .find(|n| *n == name)
}

pub fn run(data: &[u8]) {
    // As a whole header.
    if let Some(login) = parse_basic(data) {
        assert!(!login.user.contains(&b':'));
        let name = found(&login.user);
        assert_eq!(
            name.map(str::as_bytes),
            NAMES
                .iter()
                .map(|n| n.as_bytes())
                .find(|n| *n == login.user)
        );
    }
    // As a name and a password.
    let cut = crate::Numbers::of(data).below(data.len() + 1);
    let (Ok(name), Ok(password)) = (
        std::str::from_utf8(&data[..cut]),
        std::str::from_utf8(&data[cut..]),
    ) else {
        return;
    };
    if name_problem(name).is_none() {
        let login = parse_basic(basic(name, password).as_bytes()).expect("a login");
        assert_eq!((login.user, login.password), (name.into(), password.into()));
    }
}
