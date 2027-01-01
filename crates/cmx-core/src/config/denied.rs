//! What listeners hear who don't get in (`on_denied`, `on_too_many`): another mount instead of an error
//! that a radio can't show. And what they hear without a login (`preview`).

use std::time::Duration;

use super::{AuthMethod, Config, MountConfig, Warning};

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const DAY: Duration = Duration::from_secs(24 * 3600);

impl MountConfig {
    /// The mount that plays instead of `401`.
    pub fn denied_mount(&self) -> Option<&str> {
        self.on_denied.as_deref().filter(|to| *to != "401")
    }

    /// The mount that plays instead of `429`, for a user with too many streams.
    pub fn too_many_mount(&self) -> Option<&str> {
        self.on_too_many.as_deref().filter(|to| *to != "429")
    }

    /// How long a preview is, and how long after its start the same player gets another one.
    pub fn preview(&self) -> Option<(Duration, Duration)> {
        let length = self.preview.filter(|_| self.is_private())?;
        Some((
            length.as_std(),
            self.preview_every.map_or(DAY, |e| e.as_std()),
        ))
    }

    fn preview_problem(&self) -> Option<String> {
        let Some((length, every)) = self.preview() else {
            return self
                .preview_every
                .map(|_| "preview_every needs preview, the length of one".into());
        };
        if !(5 * SECOND..=60 * MINUTE).contains(&length) {
            return Some("preview must be 5s to 1h".into());
        }
        if !(MINUTE..=30 * DAY).contains(&every) {
            return Some("preview_every must be 1m to 30d".into());
        }
        (every <= length).then(|| {
            "preview_every must be longer than preview, or the preview would never end".into()
        })
    }
}

impl Config {
    pub(super) fn denied_problem(&self, m: &MountConfig) -> Option<String> {
        if !m.is_private() {
            let any = m.on_denied.is_some()
                || m.on_too_many.is_some()
                || m.preview.is_some()
                || m.preview_every.is_some();
            return any.then(|| {
                "on_denied, on_too_many, preview and preview_every are for mounts that refuse listeners: they need access = \"private\""
                    .into()
            });
        }
        if (m.denied_mount().is_some() || m.preview.is_some()) && m.takes(AuthMethod::Basic) {
            return Some(
                "on_denied and preview can't be used with \"basic\" in auth: most players send a user name and password only after a 401, so they would never get in"
                    .into(),
            );
        }
        if let Some(problem) = m.preview_problem() {
            return Some(problem);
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
            let silent = m.denied_mount().is_some() || m.preview.is_some();
            if silent && m.takes(AuthMethod::Callback) {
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
            (
                "access = \"private\"\nauth = [\"key\", \"basic\"]\npreview = \"60s\"\n[mount.basic.users]\nana = \"ANA\"".into(),
                "only after a 401",
            ),
            ("preview = \"60s\"".into(), "access = \"private\""),
            (format!("{key}preview_every = \"1h\""), "needs preview"),
            (format!("{key}preview = \"4s\""), "5s to 1h"),
            (format!("{key}preview = \"61m\""), "5s to 1h"),
            (format!("{key}preview = \"5s\"\npreview_every = \"59s\""), "1m to 30d"),
            (format!("{key}preview = \"5s\"\npreview_every = \"31d\""), "1m to 30d"),
            (format!("{key}preview = \"5m\"\npreview_every = \"5m\""), "never end"),
            (format!("{key}preview = \"60s\"\nfallback = \"/secret\""), "preview"),
        ] {
            let e = parse(&mount).unwrap_err();
            assert!(e.contains(problem), "{mount}: {e}");
        }
    }

    #[test]
    fn previews() {
        let key = "access = \"private\"\nauth = [\"key\"]\n";
        let preview = |more: &str| {
            let c = parse(&format!("{key}{more}")).unwrap();
            assert_eq!(Config::parse(&c.to_effective_toml().unwrap()).unwrap(), c);
            let times = c.mount("/a").unwrap().preview();
            times.map(|(length, every)| (length.as_secs(), every.as_secs()))
        };
        assert_eq!(preview(""), None);
        assert_eq!(preview("preview = \"60s\""), Some((60, 86_400)));
        let both = "preview = \"1h\"\npreview_every = \"30d\"";
        assert_eq!(preview(both), Some((3600, 30 * 86_400)));
        assert_eq!(
            preview("preview = \"5s\"\nfallback = \"/msg\""),
            Some((5, 86_400))
        );
    }

    #[test]
    fn logins_that_wait_for_a_401_are_warned_about() {
        let mount = "access = \"private\"\nauth = [\"callback\"]\non_denied = \"/msg\"\n[mount.callback]\nurl = \"https://a.example/\"";
        let warned = Warning::LoginNotAskedFor { mount: "/a".into() };
        assert!(parse(mount).unwrap().warnings(|_| None).contains(&warned));
        let preview = mount.replace("on_denied = \"/msg\"", "preview = \"60s\"");
        assert!(
            parse(&preview)
                .unwrap()
                .warnings(|_| None)
                .contains(&warned)
        );
        let without = mount.replace("/msg", "401");
        assert!(
            !parse(&without)
                .unwrap()
                .warnings(|_| None)
                .contains(&warned)
        );
    }
}
