//! What listeners hear who don't get in (`on_denied`, `on_too_many`): another mount instead of an error
//! that a radio can't show.

use super::{AuthMethod, Config, MountConfig, Warning};

impl MountConfig {
    /// The mount that plays instead of `401`.
    pub fn denied_mount(&self) -> Option<&str> {
        self.on_denied.as_deref().filter(|to| *to != "401")
    }

    /// The mount that plays instead of `429`, for a user with too many streams.
    pub fn too_many_mount(&self) -> Option<&str> {
        self.on_too_many.as_deref().filter(|to| *to != "429")
    }
}

impl Config {
    pub(super) fn denied_problem(&self, m: &MountConfig) -> Option<String> {
        if !m.is_private() {
            return (m.on_denied.is_some() || m.on_too_many.is_some()).then(|| {
                "on_denied and on_too_many are for mounts that refuse listeners: they need access = \"private\""
                    .into()
            });
        }
        if m.denied_mount().is_some() && m.takes(AuthMethod::Basic) {
            return Some(
                "on_denied can't be used with \"basic\" in auth: most players send a user name and password only after a 401, so they would never get in"
                    .into(),
            );
        }
        let targets = [
            ("on_denied", "401", m.denied_mount()),
            ("on_too_many", "429", m.too_many_mount()),
        ];
        targets.iter().find_map(|(option, status, to)| {
            let to = (*to)?;
            match self.mount(to) {
                None => Some(format!(
                    "{option} must be \"{status}\" or another configured mount, not {to:?}"
                )),
                Some(t) if t.is_private() => Some(format!(
                    "{option}: {to} is private, and who is refused here could not hear that either"
                )),
                Some(_) => None,
            }
        })
    }

    pub(super) fn denied_warnings(&self, out: &mut Vec<Warning>) {
        for m in &self.mounts {
            if m.denied_mount().is_some() && m.takes(AuthMethod::Callback) {
                out.push(Warning::LoginNotAskedFor {
                    mount: m.path.clone(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(mount: &str) -> Result<Config, String> {
        let text = format!(
            "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/msg\"\n[[mount]]\npath = \"/secret\"\naccess = \"private\"\nauth = [\"key\"]\n[[mount]]\npath = \"/a\"\n{mount}\n"
        );
        Config::parse(&text).map_err(|e| e.to_string())
    }

    #[test]
    fn who_is_refused_can_hear_a_public_mount() {
        let key = "access = \"private\"\nauth = [\"key\"]\n";
        let c = parse(&format!(
            "{key}on_denied = \"/msg\"\non_too_many = \"/msg\""
        ))
        .unwrap();
        let m = c.mount("/a").unwrap();
        assert_eq!(m.denied_mount(), Some("/msg"));
        assert_eq!(m.too_many_mount(), Some("/msg"));
        let c = parse(&format!("{key}on_denied = \"401\"\non_too_many = \"429\"")).unwrap();
        let m = c.mount("/a").unwrap();
        assert_eq!((m.denied_mount(), m.too_many_mount()), (None, None));

        for (mount, problem) in [
            (format!("{key}on_denied = \"/none\""), "\"/none\""),
            (format!("{key}on_denied = \"403\""), "\"403\""),
            (format!("{key}on_too_many = \"/secret\""), "is private"),
            (format!("{key}on_denied = \"/a\""), "is private"),
            ("on_denied = \"/msg\"".into(), "access = \"private\""),
            ("on_too_many = \"429\"".into(), "access = \"private\""),
            (
                "access = \"private\"\nauth = [\"key\", \"basic\"]\non_denied = \"/msg\"\n[mount.basic.users]\nana = \"ANA\"".into(),
                "only after a 401",
            ),
        ] {
            let e = parse(&mount).unwrap_err();
            assert!(e.contains(problem), "{mount}: {e}");
        }
    }

    #[test]
    fn logins_that_wait_for_a_401_are_warned_about() {
        let mount = "access = \"private\"\nauth = [\"callback\"]\non_denied = \"/msg\"\n[mount.callback]\nurl = \"https://a.example/\"";
        let warned = Warning::LoginNotAskedFor { mount: "/a".into() };
        assert!(parse(mount).unwrap().warnings(|_| None).contains(&warned));
        let without = mount.replace("/msg", "401");
        assert!(
            !parse(&without)
                .unwrap()
                .warnings(|_| None)
                .contains(&warned)
        );
    }
}
