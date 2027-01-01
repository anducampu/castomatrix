//! Which of a mount's clients may use plain HTTP, which HTTPS, and who is sent from one to the
//! other (spec "Network listeners" → per mount). For listening and the mount's metadata channels.

use cmx_core::config::{
    Access, Config, ListenConfig, MountConfig, MountSettings, RedirectToHttps, Transport,
};
use cmx_icy::request::{Method, RequestHead};

use crate::response;
use crate::status::valid_authority;
use crate::tls::cert::Certificates;

/// How a request came in, and where HTTPS is.
pub(crate) struct Way<'a> {
    pub(crate) cfg: &'a Config,
    pub(crate) listen: &'a ListenConfig,
    pub(crate) certificates: &'a Certificates,
    /// The client speaks HTTPS, with us or with a trusted proxy.
    pub(crate) https: bool,
    /// It is on this machine: nobody is in between, also without HTTPS.
    pub(crate) local: bool,
    /// The client's address, if it has one.
    pub(crate) client: Option<std::net::IpAddr>,
}

/// The host of a `Host` header, without the port; brackets stay.
pub(crate) fn host_of(authority: &str) -> &str {
    if authority.starts_with('[') {
        return authority.find(']').map_or(authority, |i| &authority[..=i]);
    }
    authority.split(':').next().unwrap_or(authority)
}

/// Whether the mount's `allow_cidrs` and `deny_cidrs` let this client listen, and see what plays.
/// Without an address nobody is on a list.
pub(crate) fn admits(mount: &MountSettings, client: Option<std::net::IpAddr>) -> bool {
    let on = |list: &[cmx_core::config::Cidr]| {
        client.is_some_and(|ip| list.iter().any(|net| net.contains(ip)))
    };
    !on(&mount.deny_cidrs) && (mount.allow_cidrs.is_empty() || on(&mount.allow_cidrs))
}

/// Whether the mount is on the lists that everybody can see (status page and JSON), for this client.
pub(crate) fn listed(mount: &MountSettings, client: Option<std::net::IpAddr>) -> bool {
    mount.access == Access::Public && admits(mount, client)
}

/// How the mount is served: a private one over HTTPS, so that nobody can read the logins. With
/// `require_tls = false` a request over plain HTTP goes on to [`crate::admission`], which takes
/// listen keys only, and what goes to a backend for Icecast.
fn transport(mount: &MountConfig) -> Transport {
    match mount.settings.access {
        Access::Public => mount.settings.transport,
        Access::Private if mount.require_tls => Transport::HttpsOnly,
        Access::Private => Transport::Any,
    }
}

/// Whether the mount may be heard over this kind of connection.
pub(crate) fn carries(mount: &MountConfig, https: bool) -> bool {
    match transport(mount) {
        Transport::Any => true,
        Transport::HttpsOnly => https,
        Transport::HttpOnly => !https,
    }
}

impl Way<'_> {
    /// `https://host[:port]` for a request to `host`: only for a name that is ours, by a
    /// certificate or `hostnames`, so that a made-up `Host` sends nobody elsewhere.
    pub(crate) fn https_base(&self, host: Option<&str>) -> Option<String> {
        let host = host.filter(|h| valid_authority(h))?.to_ascii_lowercase();
        let host = host_of(&host);
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let ours = self.certificates.covers(bare)
            || self
                .cfg
                .listen
                .iter()
                .any(|l| !l.hostnames.is_empty() && l.answers_host(Some(host)));
        if !ours {
            return None;
        }
        Some(match self.cfg.https_port(self.listen)? {
            443 => format!("https://{host}"),
            port => format!("https://{host}:{port}"),
        })
    }

    /// The answer for a request that may not go on as it came: a redirect or a refusal. `cors`:
    /// it is for a JSON channel, whose readers on other sites have to see the answer too.
    pub(crate) fn instead(
        &self,
        head: &RequestHead,
        config: &MountConfig,
        cors: bool,
    ) -> Option<Vec<u8>> {
        let mount = &config.settings;
        let answer = |status, reason, location: Option<&str>, text| {
            let mut extra = Vec::new();
            if let Some(l) = location {
                extra.push(("Location", l));
            }
            let origin = crate::cors::Cors::of(head, mount);
            if cors {
                extra.extend(origin.allow.map(|a| ("Access-Control-Allow-Origin", a)));
                extra.extend(origin.vary.then_some(("Vary", "Origin")));
                let login = ("Access-Control-Allow-Credentials", "true");
                extra.extend(origin.credentials.then_some(login));
            }
            let head_only = head.method == Method::Head;
            response::simple(head.version, status, reason, &extra, text, head_only)
        };
        let refused = |text| Some(answer(403, "Forbidden", None, text));
        if !admits(mount, self.client) {
            return refused("this mount is not for your address\n");
        }
        if self.local && mount.access == Access::Private {
            return None;
        }
        match (self.https, transport(config)) {
            (true, Transport::HttpOnly) => {
                return refused("this mount is served over plain HTTP only: use http://\n");
            }
            (true, _) | (false, Transport::HttpOnly) => return None,
            _ => {}
        }
        let redirect = match mount.redirect_to_https {
            RedirectToHttps::Never => false,
            RedirectToHttps::Browsers => is_browser(head),
            RedirectToHttps::Always => true,
        };
        if redirect {
            let query = head.query.as_deref().map(|q| format!("?{q}"));
            let target = format!("{}{}", head.path, query.unwrap_or_default());
            // Nothing that could end the header line.
            let clean = target.bytes().all(|b| b.is_ascii_graphic());
            let base = self.https_base(head.header_str("host")).filter(|_| clean);
            if let Some(base) = base {
                let to = format!("{base}{target}");
                return Some(answer(
                    307,
                    "Temporary Redirect",
                    Some(&to),
                    "use https://\n",
                ));
            }
            tracing::debug!(path = %head.path, "not redirected to HTTPS: no certificate or hostnames entry for the requested host");
        }
        if transport(config) == Transport::HttpsOnly {
            return refused("this mount is served over HTTPS only: use https://\n");
        }
        None
    }
}

/// Observed (Chromium 159, Firefox 161, 2026-12-27): every request over plain HTTP, `<audio>` and
/// `EventSource` included, has both headers. `Sec-Fetch-*` is sent to loopback addresses only.
pub(crate) fn is_browser(head: &RequestHead) -> bool {
    head.header_str("accept-language").is_some()
        && head
            .header_str("user-agent")
            .is_some_and(|ua| ua.starts_with("Mozilla/"))
}

/// The `Strict-Transport-Security` value for `host`, if the config has one.
pub(crate) fn hsts(cfg: &Config, host: Option<&str>) -> Option<String> {
    let host = host_of(host?.trim()).trim_end_matches('.');
    let age = cfg.tls.hsts.get(&host.to_ascii_lowercase())?;
    Some(format!("max-age={}", age.as_std().as_secs()))
}

/// Adds a header line to a complete response.
pub(crate) fn with_header(mut response: Vec<u8>, name: &str, value: &str) -> Vec<u8> {
    if let Some(end) = response.windows(4).position(|w| w == b"\r\n\r\n") {
        let line = format!("{name}: {value}\r\n");
        response.splice(end + 2..end + 2, line.into_bytes());
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(tls: &str, listen: &str, mount: &str) -> Config {
        Config::parse(&format!(
            "[[listen]]\naddress = \"0.0.0.0:8000\"\n{listen}\n{tls}\n[[mount]]\npath = \"/a\"\n{mount}\n"
        ))
        .unwrap()
    }

    fn head(raw: &str) -> RequestHead {
        let limits = cmx_icy::request::HeadLimits::default();
        let (head, _) = cmx_icy::request::parse_head(raw.as_bytes(), &limits)
            .unwrap()
            .unwrap();
        head
    }

    fn instead(cfg: &Config, https: bool, raw: &str) -> Option<String> {
        let way = Way {
            cfg,
            listen: &cfg.listen[0],
            certificates: &Certificates::default(),
            https,
            local: false,
            client: None,
        };
        way.instead(&head(raw), &cfg.mounts[0], false)
            .map(|r| String::from_utf8(r).unwrap())
    }

    const HOSTS: &str = "hostnames = [\"radio.test\", \"*.radio.test\"]\n";

    #[test]
    fn redirects_only_to_names_that_are_ours() {
        let always = "redirect_to_https = \"always\"";
        let c = cfg("[tls]\npublic_port = 443", HOSTS, always);
        let ask = |host: &str| {
            let raw = format!("GET /a?token=x%20y&b HTTP/1.1\r\nHost: {host}\r\n\r\n");
            instead(&c, false, &raw)
        };
        for host in ["radio.test", "RADIO.test:8000", "live.radio.test:80"] {
            let r = ask(host).unwrap();
            let name = host_of(host).to_ascii_lowercase();
            assert!(r.starts_with("HTTP/1.1 307 "), "{r}");
            assert!(
                r.contains(&format!("\r\nLocation: https://{name}/a?token=x%20y&b\r\n")),
                "{r}"
            );
        }
        for host in ["evil.test", "radio.test@evil.test", "", "radio.test/x"] {
            assert_eq!(ask(host), None, "{host}");
        }
        assert_eq!(instead(&c, false, "GET /a HTTP/1.0\r\n\r\n"), None);
        let c = cfg("[tls]\npublic_port = 8443", HOSTS, always);
        let r = instead(&c, false, "HEAD /a HTTP/1.1\r\nHost: radio.test\r\n\r\n").unwrap();
        assert!(r.contains("Location: https://radio.test:8443/a\r\n"), "{r}");
        assert!(r.ends_with("\r\n\r\n"), "{r}");
    }

    #[test]
    fn browsers_are_redirected_and_radios_are_not() {
        let c = cfg(
            "[tls]\npublic_port = 443",
            HOSTS,
            "redirect_to_https = \"browsers\"",
        );
        for (headers, redirected) in [
            (
                "User-Agent: Mozilla/5.0 (X11)\r\nAccept-Language: en\r\n",
                true,
            ),
            ("User-Agent: Mozilla/5.0 (radio)\r\n", false),
            ("User-Agent: VLC/3.0\r\nAccept-Language: en\r\n", false),
            ("", false),
        ] {
            let raw = format!("GET /a HTTP/1.1\r\nHost: radio.test\r\n{headers}\r\n");
            let r = instead(&c, false, &raw);
            assert_eq!(
                r.is_some_and(|r| r.contains(" 307 ")),
                redirected,
                "{headers}"
            );
        }
    }

    #[test]
    fn transport_decides_who_is_served() {
        let get = "GET /a HTTP/1.1\r\nHost: radio.test\r\n\r\n";
        for (transport, http, https) in [
            ("any", true, true),
            ("https_only", false, true),
            ("http_only", true, false),
        ] {
            let c = cfg("", HOSTS, &format!("transport = \"{transport}\""));
            for (tls, ok) in [(false, http), (true, https)] {
                let r = instead(&c, tls, get);
                assert_eq!(r.is_none(), ok, "{transport} {tls}");
                assert!(r.is_none_or(|r| r.starts_with("HTTP/1.1 403 ")));
            }
        }
        // A redirect that can't be made leaves the refusal.
        let c = cfg(
            "[tls]\npublic_port = 443",
            "",
            "transport = \"https_only\"\nredirect_to_https = \"always\"",
        );
        assert!(instead(&c, false, get).unwrap().contains(" 403 "));
    }

    #[test]
    fn hsts_is_for_the_named_host_only() {
        let c = cfg("[tls.hsts]\n\"Radio.test\" = \"30d\"\n", "", "");
        for host in ["radio.test", "radio.test:8443", "RADIO.TEST."] {
            assert_eq!(hsts(&c, Some(host)).unwrap(), "max-age=2592000");
        }
        assert_eq!(hsts(&c, Some("www.radio.test")), None);
        assert_eq!(hsts(&c, None), None);
        let r = response::simple(
            cmx_icy::request::Version::Http11,
            200,
            "OK",
            &[],
            "x\r\n\r\ny",
            false,
        );
        let r = String::from_utf8(with_header(r, "A", "b")).unwrap();
        assert!(r.ends_with("nosniff\r\nA: b\r\n\r\nx\r\n\r\ny"), "{r}");
    }
}
