//! Paths and methods.

use cmx_auth::Permission;
use cmx_icy::request::Method;

/// An endpoint, by its path. Mounts are named as in the config, with the leading `/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint<'a> {
    /// `/openapi.json`
    Description,
    /// `/server`
    Server,
    /// `/mounts`
    Mounts,
    /// `/mounts/{mount}`
    Mount(&'a str),
    /// `/mounts/{mount}/source`
    Source(&'a str),
    /// `/mounts/{mount}/listeners`
    Listeners(&'a str),
    /// `/mounts/{mount}/history`
    History(&'a str),
    /// `/mounts/{mount}/metadata`
    Metadata(&'a str),
    /// `/listeners/{id}`
    Listener(&'a str),
    /// `/tokens`
    Tokens,
    /// `/tokens/{id}`
    Token(&'a str),
    /// `/listen-keys`
    ListenKeys,
    /// `/listen-keys/{id}`
    ListenKey(&'a str),
    /// `/sessions`
    Sessions,
    /// `/stats/hours`
    Hours,
    /// `/stats/songs`
    Songs,
    /// `/sessions/revoke`
    Revoke,
    /// `/audit`
    Audit,
    /// `/certificates`
    Certificates,
    /// `/webhooks/{name}/test`
    WebhookTest(&'a str),
    /// `/reload`
    Reload,
}

/// What a client must show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Nothing.
    Nothing,
    /// A login that may set the mount's titles: a token, or a password from the config.
    Titles,
    /// A token that may read the statistics.
    View,
    /// A token that may control the mount.
    Operate,
    /// A token that may manage listen keys, each for its own mounts.
    ManageKeys,
    /// An admin's token.
    Administer,
}

impl Need {
    /// The least role that has it, as the description names it.
    pub fn role(self) -> &'static str {
        match self {
            Self::Nothing => "none",
            Self::Titles => "metadata",
            Self::View => "viewer",
            Self::Operate => "operator",
            Self::ManageKeys => "keys",
            Self::Administer => "admin",
        }
    }

    /// What a token must allow. `mount`: the one it is about.
    pub fn permission(self, mount: &str) -> Option<Permission<'_>> {
        match self {
            Self::Nothing => None,
            Self::Titles => Some(Permission::SetMetadata(mount)),
            Self::View => Some(Permission::View),
            Self::Operate => Some(Permission::Operate(mount)),
            Self::ManageKeys => Some(Permission::ManageKeys),
            Self::Administer => Some(Permission::Administer),
        }
    }
}

const ROOT: &str = "/api/v1/";
/// Ends the mount's path where it could be taken for something else: `/mounts/a/source/-` is the
/// mount `/a/source`, `/mounts/a/source` the source of `/a`.
const END: &str = "/-";

/// Endings of a mount's path that make its URL need [`END`] (`castomatrix check-config` says so).
pub const NO_MOUNT_SUFFIX: [&str; 4] = ["/source", "/listeners", "/history", "/-"];

/// What there is under a mount.
type Part = for<'a> fn(&'a str) -> Endpoint<'a>;
const PARTS: [(&str, Part); 4] = [
    ("/source", |m| Endpoint::Source(m)),
    ("/listeners", |m| Endpoint::Listeners(m)),
    ("/history", |m| Endpoint::History(m)),
    ("/metadata", |m| Endpoint::Metadata(m)),
];

impl<'a> Endpoint<'a> {
    /// Every kind, with example values, and its path in the description.
    pub const ALL: [(Endpoint<'static>, &'static str); 21] = [
        (Endpoint::Description, "/openapi.json"),
        (Endpoint::Server, "/server"),
        (Endpoint::Mounts, "/mounts"),
        (Endpoint::Mount("/live"), "/mounts/{mount}"),
        (Endpoint::Source("/live"), "/mounts/{mount}/source"),
        (Endpoint::Listeners("/live"), "/mounts/{mount}/listeners"),
        (Endpoint::History("/live"), "/mounts/{mount}/history"),
        (Endpoint::Metadata("/live"), "/mounts/{mount}/metadata"),
        (Endpoint::Listener("0123456789abcdef"), "/listeners/{id}"),
        (Endpoint::Tokens, "/tokens"),
        (Endpoint::Token("7KQ2M9XA"), "/tokens/{id}"),
        (Endpoint::ListenKeys, "/listen-keys"),
        (Endpoint::ListenKey("3VX8R1TC"), "/listen-keys/{id}"),
        (Endpoint::Sessions, "/sessions"),
        (Endpoint::Hours, "/stats/hours"),
        (Endpoint::Songs, "/stats/songs"),
        (Endpoint::Revoke, "/sessions/revoke"),
        (Endpoint::Audit, "/audit"),
        (Endpoint::Certificates, "/certificates"),
        (Endpoint::WebhookTest("website"), "/webhooks/{name}/test"),
        (Endpoint::Reload, "/reload"),
    ];

    /// The endpoint of a request's path, which [`cmx_core::path::check_path`] has let through.
    /// Whether the mount, listener or token exists is another question.
    pub fn find(path: &'a str) -> Option<Self> {
        // Mount paths keep their leading slash, so it is cut off the prefix.
        let rest = path.strip_prefix(ROOT)?;
        let one = |id: &'a str| (!id.is_empty() && !id.contains('/')).then_some(id);
        Some(match rest {
            "openapi.json" => Self::Description,
            "server" => Self::Server,
            "mounts" => Self::Mounts,
            "tokens" => Self::Tokens,
            "listen-keys" => Self::ListenKeys,
            "sessions" => Self::Sessions,
            "stats/hours" => Self::Hours,
            "stats/songs" => Self::Songs,
            "sessions/revoke" => Self::Revoke,
            "audit" => Self::Audit,
            "certificates" => Self::Certificates,
            "reload" => Self::Reload,
            _ => {
                if let Some(id) = rest.strip_prefix("listeners/") {
                    return one(id).map(Self::Listener);
                }
                if let Some(id) = rest.strip_prefix("tokens/") {
                    return one(id).map(Self::Token);
                }
                if let Some(id) = rest.strip_prefix("listen-keys/") {
                    return one(id).map(Self::ListenKey);
                }
                if let Some(name) = rest.strip_prefix("webhooks/") {
                    return one(name.strip_suffix("/test")?).map(Self::WebhookTest);
                }
                return under_mount(rest.strip_prefix("mounts")?);
            }
        })
    }

    /// The methods it has besides `HEAD` (wherever there is `GET`) and `OPTIONS`.
    pub fn methods(&self) -> &'static [(Method, Need)] {
        match self {
            Self::Description => &[(Method::Get, Need::Nothing)],
            Self::Server
            | Self::Mounts
            | Self::Mount(_)
            | Self::Certificates
            | Self::Hours
            | Self::Songs => &[(Method::Get, Need::View)],
            Self::Sessions => &[(Method::Get, Need::Operate)],
            Self::Source(_) => &[
                (Method::Get, Need::Operate),
                (Method::Delete, Need::Operate),
            ],
            Self::Listeners(_) => &[(Method::Get, Need::Operate), (Method::Patch, Need::Operate)],
            Self::History(_) => &[(Method::Get, Need::Nothing)],
            Self::Metadata(_) => &[
                (Method::Post, Need::Titles),
                (Method::Patch, Need::Titles),
                (Method::Delete, Need::Titles),
            ],
            Self::Listener(_) => &[(Method::Delete, Need::Operate)],
            Self::Tokens => &[
                (Method::Get, Need::Administer),
                (Method::Post, Need::Administer),
            ],
            Self::Token(_) => &[
                (Method::Patch, Need::Administer),
                (Method::Delete, Need::Administer),
            ],
            Self::ListenKeys => &[
                (Method::Get, Need::ManageKeys),
                (Method::Post, Need::ManageKeys),
            ],
            Self::ListenKey(_) => &[
                (Method::Get, Need::ManageKeys),
                (Method::Patch, Need::ManageKeys),
                (Method::Delete, Need::ManageKeys),
            ],
            Self::Revoke => &[(Method::Post, Need::ManageKeys)],
            Self::Audit => &[(Method::Get, Need::Administer)],
            Self::Reload | Self::WebhookTest(_) => &[(Method::Post, Need::Administer)],
        }
    }

    /// What `method` needs here; `None`: there is no such method.
    pub fn need(&self, method: Method) -> Option<Need> {
        let method = if method == Method::Head {
            Method::Get
        } else {
            method
        };
        let found = self.methods().iter().find(|(m, _)| *m == method)?;
        Some(found.1)
    }

    /// The `Allow` header.
    pub fn allow(&self) -> String {
        let mut names: Vec<&str> = Vec::new();
        for (method, _) in self.methods() {
            names.push(method.as_str());
            if *method == Method::Get {
                names.push("HEAD");
            }
        }
        names.join(", ")
    }

    /// The mount it is about.
    pub fn mount(&self) -> Option<&'a str> {
        match *self {
            Self::Mount(m)
            | Self::Source(m)
            | Self::Listeners(m)
            | Self::History(m)
            | Self::Metadata(m) => Some(m),
            _ => None,
        }
    }
}

/// `rest`: what follows `/api/v1/mounts`.
fn under_mount(rest: &str) -> Option<Endpoint<'_>> {
    let mount = |m| (m != "/" && cmx_core::path::check_path(m).is_ok()).then_some(m);
    if let Some(m) = rest.strip_suffix(END).filter(|m| !m.is_empty()) {
        return mount(m).map(Endpoint::Mount);
    }
    for (name, part) in PARTS {
        // `/mounts/source`: a mount of that name.
        if let Some(m) = rest.strip_suffix(name).filter(|m| !m.is_empty()) {
            let m = m.strip_suffix(END).filter(|m| !m.is_empty()).unwrap_or(m);
            return mount(m).map(part);
        }
    }
    mount(rest).map(Endpoint::Mount)
}

/// The path of a mount's own endpoint, to which `/source` and the others can be added.
pub fn mount_url(mount: &str) -> String {
    let ambiguous = NO_MOUNT_SUFFIX
        .iter()
        .any(|s| mount.len() > s.len() && mount.ends_with(s));
    let end = if ambiguous { END } else { "" };
    format!("/api/v1/mounts{mount}{end}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_endpoint_is_found_by_its_path() {
        for (endpoint, path) in Endpoint::ALL {
            let id = match endpoint {
                Endpoint::Listener(id) | Endpoint::Token(id) | Endpoint::ListenKey(id) => id,
                _ => "",
            };
            let path = path.replace("{mount}", "live").replace("{id}", id);
            let path = path.replace("{name}", "website");
            let path = format!("/api/v1{path}");
            assert_eq!(Endpoint::find(&path), Some(endpoint), "{path}");
        }
        for bad in [
            "",
            "/",
            "/api",
            "/api/v1",
            "/api/v1/",
            "/api/v2/server",
            "/api/v1/servers",
            "/api/v1/server/x",
            "/api/v1/mounts/",
            "/api/v1/mountslive",
            "/api/v1/tokens/",
            "/api/v1/tokens/a/b",
            "/api/v1/listen-keys/",
            "/api/v1/listen-keys/a/b",
            "/api/v1/listeners",
            "/api/v1/sessions/",
            "/api/v1/stats",
            "/api/v1/listeners/",
            "/api/v1/webhooks/website",
            "/api/v1/webhooks//test",
            "/api/v1/webhooks/a/b/test",
            "/api/v1/mounts/a//source",
            "/api/v1/mounts/../source",
        ] {
            assert_eq!(Endpoint::find(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_last_word_decides_and_a_dash_ends_the_mount() {
        use Endpoint::{Mount, Source};
        for (path, expected) in [
            ("/radio/live/source", Source("/radio/live")),
            ("/source", Mount("/source")),
            ("/source/source", Source("/source")),
            ("/radio/source/-", Mount("/radio/source")),
            ("/radio/source/-/source", Source("/radio/source")),
            ("/-", Mount("/-")),
            ("/-/source", Source("/-")),
            ("/live/-", Mount("/live")),
        ] {
            let path = format!("/api/v1/mounts{path}");
            assert_eq!(Endpoint::find(&path), Some(expected), "{path}");
        }
    }

    #[test]
    fn every_mount_has_a_url_that_leads_to_it() {
        for mount in [
            "/live",
            "/a/b",
            "/source",
            "/a/source",
            "/a/listeners",
            "/a/history",
            "/-",
            "/a/-",
            "/a/-/-",
            "/a/source/-",
        ] {
            let url = mount_url(mount);
            assert_eq!(Endpoint::find(&url), Some(Endpoint::Mount(mount)), "{url}");
            let source = format!("{url}/source");
            assert_eq!(Endpoint::find(&source), Some(Endpoint::Source(mount)));
        }
    }

    #[test]
    fn methods() {
        let e = Endpoint::Source("/live");
        assert_eq!(e.need(Method::Head), Some(Need::Operate));
        assert_eq!(e.need(Method::Put), None);
        assert_eq!(e.allow(), "GET, HEAD, DELETE");
        assert_eq!(Endpoint::Reload.need(Method::Head), None);
    }
}
