use std::path::Path;

use cmx_core::config::{Config, MountConfig, Tls};

use super::*;

const FILES: [(&str, &str); 7] = [
    (
        "one-mount",
        include_str!("../../tests/icecast/one-mount.xml"),
    ),
    (
        "no-mounts",
        include_str!("../../tests/icecast/no-mounts.xml"),
    ),
    (
        "eight-mounts",
        include_str!("../../tests/icecast/eight-mounts.xml"),
    ),
    ("relays", include_str!("../../tests/icecast/relays.xml")),
    ("https", include_str!("../../tests/icecast/https.xml")),
    ("private", include_str!("../../tests/icecast/private.xml")),
    ("url-auth", include_str!("../../tests/icecast/url-auth.xml")),
];

fn file(name: &str) -> &'static str {
    FILES.iter().find(|(n, _)| *n == name).unwrap().1
}

fn options<'a>() -> Options<'a> {
    Options {
        mounts: &[],
        status: None,
        relay_from: None,
        secrets_file: Path::new("/etc/castomatrix/secrets.toml"),
    }
}

fn import(text: &str) -> (Imported, Config) {
    import_with(text, &options())
}

fn import_with(text: &str, options: &Options) -> (Imported, Config) {
    let imported = convert(text, options).unwrap();
    let config = Config::parse(&imported.config).unwrap();
    (imported, config)
}

/// A whole file around `body`.
fn icecast(body: &str) -> String {
    format!(
        "<icecast><authentication><source-password>global-source-pw</source-password></authentication>\n\
         <listen-socket><port>8000</port></listen-socket>\n{body}</icecast>"
    )
}

fn mount<'a>(config: &'a Config, path: &str) -> &'a MountConfig {
    config.mount(path).unwrap_or_else(|| panic!("no {path}"))
}

fn secret<'a>(i: &'a Imported, name: &str) -> Option<&'a str> {
    let all = i.secrets.iter().chain(&i.environment);
    let mut found = all.filter(|s| s.name == name);
    let one = found.next().unwrap_or_else(|| panic!("no {name}"));
    assert!(found.next().is_none(), "{name} twice");
    one.password.as_deref()
}

/// Whether some note has all of `words`; important or not.
fn noted(i: &Imported, important: bool, words: &[&str]) -> bool {
    let has = |n: &&Note| n.important == important && words.iter().all(|w| n.text.contains(w));
    i.notes.iter().any(|n| has(&n))
}

#[test]
fn a_small_station() {
    let (i, c) = import(file("one-mount"));
    assert_eq!(c.server.location.as_deref(), Some("Cluj"));
    assert_eq!(
        c.server.admin_contact.as_deref(),
        Some("studio@example.com")
    );
    assert_eq!(c.limits.max_listeners, 150);
    assert_eq!(c.limits.header_timeout.to_string(), "15s");
    assert_eq!(c.listen[0].address.to_string(), "0.0.0.0:8000");
    let m = mount(&c, "/live.mp3");
    assert_eq!(m.settings.max_listeners, 100);
    assert_eq!(
        m.settings.icy_name.as_deref(),
        Some("Radio Exemplu & Prietenii")
    );
    assert_eq!(m.settings.icy_description.as_deref(), Some("Muzică bună"));
    assert_eq!(m.source_password_env.as_deref(), Some("CMX_SOURCE"));
    // Short: kept. A well-known default: not kept.
    assert_eq!(secret(&i, "CMX_SOURCE"), Some("studio77"));
    assert_eq!(secret(&i, "CMX_ADMIN_PASSWORD"), None);
    assert!(noted(&i, true, &["source password", "weak"]));
    assert!(noted(&i, true, &["admin password", "well-known default"]));
    assert!(noted(&i, false, &["burst-size", "bytes"]));
    assert_eq!(i.mounts, 1);
}

#[test]
fn mounts_named_elsewhere() {
    let (i, c) = import(file("no-mounts"));
    assert!(c.mounts.is_empty());
    assert!(noted(&i, true, &["no mounts", "--mount"]));
    assert!(noted(&i, true, &["\"boss\""]));

    let named = ["/a".to_owned(), "/b".to_owned()];
    for (status, expect) in [
        (r#"{"icestats":{"admin":"x"}}"#, vec!["/a", "/b"]),
        (
            r#"{"icestats":{"source":{"listenurl":"http://h:8000/c.ogg"}}}"#,
            vec!["/a", "/b", "/c.ogg"],
        ),
        (
            r#"{"icestats":{"source":[{"listenurl":"http://h:8000/b"},{"listenurl":"http://h:8000/x/y"},{}]}}"#,
            vec!["/a", "/b", "/x/y"],
        ),
    ] {
        let o = Options {
            mounts: &named,
            status: Some(status),
            ..options()
        };
        let (i, c) = import_with(file("no-mounts"), &o);
        let paths: Vec<_> = c.mounts.iter().map(|m| m.path.as_str()).collect();
        assert_eq!(paths, expect);
        assert_eq!(
            c.mounts[0].source_password_env.as_deref(),
            Some("CMX_SOURCE")
        );
        assert!(c.mounts[0].settings.burst.is_zero());
        assert_eq!(
            i.secrets.len(),
            2,
            "one shared by all mounts, and the admin's"
        );
    }
    let bad = ["live".to_owned()];
    let e = convert(
        file("no-mounts"),
        &Options {
            mounts: &bad,
            ..options()
        },
    );
    assert!(matches!(e, Err(ImportError::Mount(_))), "{e:?}");
    for status in ["", "<html>", "[]", "{}"] {
        let e = convert(
            file("no-mounts"),
            &Options {
                status: Some(status),
                ..options()
            },
        );
        assert_eq!(e.unwrap_err(), ImportError::Status);
    }
}

#[test]
fn defaults_fallbacks_and_passwords() {
    let (i, c) = import(file("eight-mounts"));
    let live = mount(&c, "/live");
    assert_eq!(live.fallback.as_deref(), Some("/studio2"));
    assert!(live.settings.fallback_override);
    assert_eq!(live.settings.max_listeners, 5000, "-1: no limit of its own");
    assert_eq!(
        live.settings.icy_genre.as_deref(),
        Some("Talk"),
        "from the defaults"
    );
    let auto = mount(&c, "/autodj");
    assert!(!auto.settings.fallback_override, "missing means off");
    assert_eq!(auto.settings.max_listeners, 1000);
    assert_eq!(auto.fallback.as_deref(), Some("/silence.mp3"));
    assert!(c.mount("/silence.mp3").is_some());
    assert!(noted(&i, true, &["/silence.mp3", "was added"]));
    assert!(mount(&c, "/news").settings.fallback_override);
    assert_eq!(mount(&c, "/sport").fallback, None, "it would be a loop");
    assert!(noted(&i, true, &["/sport", "leads back"]));

    let password = |path: &str| secret(&i, mount(&c, path).source_password_env.as_deref().unwrap());
    assert_eq!(password("/live"), Some("live-source-pw"));
    assert_eq!(password("/studio2"), Some("defaults-source-pw"));
    assert_eq!(password("/silence.mp3"), Some("defaults-source-pw"));
    assert_eq!(password("/dj"), Some("dj-source-pw"));
    assert!(noted(&i, true, &["/dj", "\"dj\"", "\"source\""]));
    assert_eq!(password("/test_a"), Some("underscore-pw"));
    assert!(
        !i.secrets
            .iter()
            .any(|s| s.password.as_deref() == Some("global-source-pw")),
        "not used by any mount"
    );
    assert_eq!(mount(&c, "/test-a").settings.metaint, 8192);
    assert!(c.mount("noslash").is_none());
    assert!(noted(&i, true, &["Shoutcast"]));
    assert!(noted(&i, true, &["/test-a", "time a listener may stay"]));
}

#[test]
fn names_of_passwords_never_collide() {
    let (i, c) = import(&icecast(
        "<mount><mount-name>/a-b</mount-name><password>first-password</password></mount>\
         <mount><mount-name>/a_b</mount-name><password>second-password</password></mount>\
         <mount><mount-name>/default</mount-name><password>third-password</password></mount>\
         <mount><mount-name>/ș</mount-name><password>fourth-password</password></mount>",
    ));
    for (path, password) in [
        ("/a-b", "first-password"),
        ("/a_b", "second-password"),
        ("/default", "third-password"),
    ] {
        let name = mount(&c, path).source_password_env.clone().unwrap();
        assert_eq!(secret(&i, &name), Some(password));
    }
}

#[test]
fn relays() {
    let (i, c) = import(file("relays"));
    let relay = |path: &str| mount(&c, path).relay.clone().unwrap();
    assert_eq!(
        relay("/open.ogg").url.to_string(),
        "http://up.example.com:8000/open.ogg"
    );
    assert!(relay("/open.ogg").on_demand, "relays-on-demand");
    let partner = relay("/partner");
    assert!(!partner.on_demand);
    assert_eq!(partner.username.as_deref(), Some("relay-user"));
    assert_eq!(partner.password_env.as_deref(), Some("CMX_RELAY_PARTNER"));
    assert_eq!(
        secret(&i, "CMX_RELAY_PARTNER"),
        Some("it's a \"relay\" $ecret")
    );
    assert_eq!(
        mount(&c, "/partner").settings.icy_name.as_deref(),
        Some("Partner")
    );
    assert!(!relay("/backup").on_demand, "it is a fallback");
    assert_eq!(
        relay("/nested").url.to_string(),
        "http://up.example.com:8000/new"
    );
    assert!(mount(&c, "/live").relay.is_none());
}

#[test]
fn relay_from_the_old_server() {
    let o = Options {
        relay_from: Some("http://old.example.com:8000/"),
        ..options()
    };
    let (_, c) = import_with(file("relays"), &o);
    let url = |path: &str| mount(&c, path).relay.as_ref().unwrap().url.to_string();
    assert_eq!(url("/live"), "http://old.example.com:8000/live");
    assert_eq!(
        url("/partner"),
        "http://up.example.com:8000/closed",
        "it has its own"
    );
    for bad in ["old:8000", "http://old/live", "http://u:p@old", "ftp://old"] {
        let e = convert(
            file("relays"),
            &Options {
                relay_from: Some(bad),
                ..options()
            },
        );
        assert!(matches!(e, Err(ImportError::RelayFrom(_))), "{bad}: {e:?}");
    }
}

#[test]
fn sockets_and_certificates() {
    let (i, c) = import(file("https"));
    let of = |n: usize| (c.listen[n].address.to_string(), c.listen[n].tls);
    assert_eq!(of(0), ("0.0.0.0:8000".into(), Tls::Off));
    assert_eq!(of(1), ("0.0.0.0:8443".into(), Tls::On));
    assert_eq!(of(2), ("[::1]:8444".into(), Tls::On));
    assert_eq!(c.tls.certificates.len(), 1);
    assert_eq!(
        c.tls.certificates[0].key,
        Path::new("/etc/icecast2/bundle.pem")
    );
    let deny = c.limits.deny_cidrs_file.as_deref();
    assert_eq!(deny, Some(Path::new("/etc/icecast2/deny")));
    assert!(noted(&i, false, &["deny-ip", "on a reload"]));
    for (paths, says) in [
        ("<deny-ip>deny.txt</deny-ip>", "no absolute path"),
        ("<allow-ip>/etc/icecast2/allow</allow-ip>", "allow_cidrs"),
    ] {
        let (i, c) = import(&format!("<icecast><paths>{paths}</paths></icecast>"));
        assert_eq!(c.limits.deny_cidrs_file, None);
        assert!(noted(&i, true, &[says, "everybody may connect"]), "{paths}");
    }

    // One that can't be made is left out, never opened wider or without TLS.
    for (socket, says) in [
        ("<port>8443</port><ssl>1</ssl>", "no <ssl-certificate>"),
        (
            "<port>9000</port><bind-address>studio.lan</bind-address>",
            "not an IP address",
        ),
        ("<port>0</port>", "no valid port"),
        ("<port>99999</port>", "no valid port"),
        ("<port>8000</port>", "same socket"),
    ] {
        let (i, c) = import(&icecast(&format!(
            "<listen-socket>{socket}</listen-socket>"
        )));
        assert_eq!(c.listen.len(), 1, "{socket}");
        assert!(
            noted(&i, true, &["left out", says]),
            "{socket}: {:?}",
            i.notes
        );
    }
}

#[test]
fn a_private_mount_never_becomes_public() {
    let named = ["/premium".to_owned(), "/ok".to_owned()];
    let status = r#"{"icestats":{"source":[{"listenurl":"http://h/members"},{"listenurl":"http://h/premium"}]}}"#;
    let o = Options {
        mounts: &named,
        status: Some(status),
        relay_from: Some("http://old:8000"),
        ..options()
    };
    let (i, c) = import_with(file("private"), &o);
    assert!(c.mount("/premium").is_none());
    assert!(mount(&c, "/members").asks().is_some());
    assert!(noted(&i, true, &["/members", "https://", "secret"]));
    assert!(c.mount("/live").is_some() && c.mount("/ok").is_some());
    assert_eq!(mount(&c, "/live").fallback, None);
    assert!(noted(&i, true, &["/premium", "left out"]));
    assert!(noted(&i, true, &["/live", "fallback", "/premium"]));
    assert!(noted(&i, true, &["/hidden", "status page"]));
    assert!(i.config.contains("# \"/premium\" is not here"));

    // The login may be in the defaults, or in a second block of the same mount.
    let login = "<authentication type=\"url\"/>";
    for body in [
        format!(
            "<mount type=\"default\">{login}</mount><mount><mount-name>/x</mount-name></mount>"
        ),
        format!(
            "<mount><mount-name>/x</mount-name></mount><mount><mount-name>/x</mount-name>{login}</mount>"
        ),
        format!(
            "<relay><server>h</server><mount>/x</mount></relay><mount><mount-name>/x</mount-name>{login}</mount>"
        ),
        format!(
            "<mount><mount-name>/y</mount-name><fallback-mount>/x</fallback-mount></mount><mount><mount-name>/x</mount-name>{login}</mount>"
        ),
    ] {
        let named = ["/x".to_owned()];
        let (_, c) = import_with(
            &icecast(&body),
            &Options {
                mounts: &named,
                ..options()
            },
        );
        assert!(c.mount("/x").is_none(), "{body}");
    }
}

#[test]
fn a_backend_for_listeners_is_taken_over() {
    let (i, c) = import(file("url-auth"));
    let members = mount(&c, "/members");
    let asks = members.asks().unwrap();
    assert!(members.asks_over_http() && members.is_private());
    assert_eq!(asks.url.target(), "/add");
    assert_eq!(asks.remove_url.as_ref().unwrap().target(), "/remove");
    assert_eq!(asks.allow_header(), ("X-Member", "yes"));
    assert_eq!(asks.time_limit_header(), "X-Seconds");
    assert_eq!(members.fallback.as_deref(), Some("/spare"));
    assert_eq!(mount(&c, "/plain").asks().unwrap().allow_header().1, "1");
    // Who listens there was never asked about.
    assert_eq!(mount(&c, "/open").fallback, None);
    assert!(noted(&i, true, &["/open", "fallback", "/plain"]));
    assert!(c.mount("/studio").is_none());
    assert!(noted(&i, true, &["/studio", "left out", "stream_auth"]));

    // From the defaults, for mounts without one of their own, wherever they come from.
    let add = "<option name=\"listener_add\" value=\"https://h.example/a\"/>";
    let defaults = format!(
        "<mount type=\"default\"><authentication type=\"url\">{add}</authentication></mount>"
    );
    let named = ["/named".to_owned()];
    let options = Options {
        mounts: &named,
        ..options()
    };
    let body = format!(
        "{defaults}<mount><mount-name>/x</mount-name></mount><relay><server>h</server><mount>/r</mount></relay>\
        <mount><mount-name>/own</mount-name><authentication type=\"htpasswd\"/></mount>"
    );
    let (_, c) = import_with(&icecast(&body), &options);
    for path in ["/x", "/r", "/named"] {
        assert!(mount(&c, path).asks().is_some(), "{path}");
    }
    assert!(c.mount("/own").is_none());

    for (options, why) in [
        (String::new(), "no listener_add"),
        (format!("{add}{add}"), "twice"),
        (
            format!("{add}<option name=\"username\" value=\"hunter2\"/>"),
            "username",
        ),
        (
            add.replace("https://h", "https://u:hunter2@h"),
            "can't be used",
        ),
        (
            add.replace("https://h.example", "http://8.8.8.8/hunter2"),
            "must be https://",
        ),
        (
            format!("{add}<option name=\"auth_header\" value=\"hunter2\"/>"),
            "a header and its value",
        ),
        (format!("{add}<role/>"), "<role>"),
    ] {
        let body = format!(
            "<mount><mount-name>/x</mount-name><authentication type=\"url\">{options}</authentication></mount>"
        );
        let (i, c) = import(&icecast(&body));
        assert!(c.mount("/x").is_none(), "{options}");
        assert!(
            noted(&i, true, &["/x", "left out", why]),
            "{why}: {:?}",
            i.notes
        );
        assert!(!visible(&i).contains("hunter2"), "{options}");
    }
}

/// Every setting of the files is converted or in the notes: nothing disappears.
#[test]
fn nothing_is_dropped_silently() {
    const CONVERTED: &[&str] = &[
        "admin",
        "admin-password",
        "admin-user",
        "bind-address",
        "burst-on-connect",
        "clients",
        "fallback-mount",
        "fallback-override",
        "genre",
        "header-timeout",
        "local-mount",
        "location",
        "max-listeners",
        "mount",
        "mount-name",
        "mp3-metadata-interval",
        "on-demand",
        "password",
        "port",
        "relay",
        "relays-on-demand",
        "server",
        "source-password",
        "source-timeout",
        "ssl",
        "ssl-certificate",
        "stream-description",
        "stream-name",
        "stream-url",
        "upstream",
        "uri",
        "username",
        // Blocks, whose settings count, and the login of a mount that is left out.
        "authentication",
        "icecast",
        "limits",
        "listen-socket",
        "option",
        "paths",
        // Said in other words: "announced to a directory", "static files", "a time a listener may stay" …
        "alias",
        "charset",
        "fileserve",
        "hidden",
        "intro",
        "max-listener-duration",
        "public",
        "shoutcast-mount",
    ];
    for (name, text) in FILES {
        let (i, _) = import(text);
        let doc = roxmltree::Document::parse(text).unwrap();
        for node in doc.descendants().filter(roxmltree::Node::is_element) {
            let tag = node.tag_name().name();
            let parent = node.parent_element().map(|p| p.tag_name().name());
            let inside = matches!(parent, Some("logging" | "security"));
            let listed = i.notes.iter().any(|n| n.text.contains(tag));
            assert!(
                inside || CONVERTED.contains(&tag) || listed,
                "{name}: <{tag}>"
            );
        }
    }
    // Unknown ones, wherever they are.
    let (i, _) = import(&icecast(
        "<limits><new-a>1</new-a></limits><new-b/><paths><new-c/></paths><authentication><new-d/></authentication>\
         <listen-socket><port>9000</port><new-e>1</new-e></listen-socket><mount><mount-name>/x</mount-name><new-f/></mount>\
         <relay><server>h</server><new-g/><upstream><new-h/></upstream></relay>",
    ));
    for c in 'a'..='h' {
        assert!(
            noted(&i, true, &[&format!("new-{c}")]),
            "new-{c}: {:?}",
            i.notes
        );
    }
}

/// Everything the user sees, except the files made for passwords.
fn visible(i: &Imported) -> String {
    format!("{i:?}\n{}", i.config)
}

#[test]
fn no_password_is_shown() {
    for (name, text) in FILES {
        let (i, _) = import(text);
        // The address of a backend is a setting, also with a secret in it: a note says so.
        let (config, rest): (Vec<_>, Vec<_>) = visible(&Imported {
            config: String::new(),
            ..i.clone()
        })
        .lines()
        .chain(i.config.lines())
        .map(str::to_owned)
        .partition(|l| l.starts_with("url = \"http://auth.example.com/"));
        assert_eq!(config.len(), usize::from(name == "private"));
        let seen = rest.join("\n");
        for word in [
            "studio77",
            "relay-pw",
            "source-pw",
            "admin-pw",
            "url-secret",
            "$ecret",
            "long-source",
            "long-admin",
            "underscore-pw",
        ] {
            assert!(!seen.contains(word), "{name}: {word}");
        }
        assert!(!seen.to_lowercase().contains("hackme"), "{name}");
    }
    // In places where it doesn't belong.
    for body in [
        "<relay><server>http://u:TopSecret@h</server></relay>",
        "<relay><local-mount>/x</local-mount><upstream><uri>http://u:TopSecret@h/x</uri></upstream></relay>",
        "<relay><server>h</server><username>u</username><password>TopSecret\n</password></relay>",
        "<source-password>TopSecret</source-password>",
        "<authentication><source-password>TopSecret\t</source-password></authentication><mount><mount-name>/x</mount-name></mount>",
    ] {
        let (i, _) = import(&icecast(body));
        assert!(
            !visible(&i).contains("TopSecret"),
            "{body}: {}",
            visible(&i)
        );
    }
    for broken in [
        "<icecast><source-password>TopSecret&b</source-password></icecast>",
        "<icecast><source-password>&TopSecret;</source-password></icecast>",
        "<icecast><source-password>TopSecret<x</source-password></icecast>",
        "<icecast><source-password>a</TopSecret></icecast>",
        "<TopSecret/>",
    ] {
        let e = convert(broken, &options()).unwrap_err().to_string();
        assert!(!e.contains("TopSecret"), "{e}");
    }
}

#[test]
fn broken_files() {
    let deep = format!(
        "<icecast>{}{}</icecast>",
        "<a>".repeat(90_000),
        "</a>".repeat(90_000)
    );
    let doctype = "<!DOCTYPE icecast [<!ENTITY a SYSTEM \"file:///etc/passwd\">]><icecast><location>&a;</location></icecast>";
    for (text, error) in [
        ("", ImportError::Xml(1)),
        ("not xml", ImportError::Xml(1)),
        ("<icecast>\n<a></b></icecast>", ImportError::Xml(2)),
        ("<icecast>\n<location>x</location>\n", ImportError::CutOff),
        ("<shoutcast/>", ImportError::NotIcecast),
        (doctype, ImportError::Dtd),
    ] {
        assert_eq!(convert(text, &options()).unwrap_err(), error, "{text}");
    }
    // Deep nesting must not end the process.
    let _ = convert(&deep, &options());
    let many: String = (0..=MAX_MOUNTS)
        .map(|n| format!("<mount><mount-name>/{n}</mount-name></mount>"))
        .collect();
    assert_eq!(
        convert(&icecast(&many), &options()).unwrap_err(),
        ImportError::TooManyMounts
    );

    assert_eq!(decode(b"\xEF\xBB\xBF<icecast/>").unwrap(), "<icecast/>");
    assert_eq!(
        decode(b"<icecast>\xE9</icecast>").unwrap_err(),
        ImportError::Encoding
    );
    let latin = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><icecast><location>Orl\xE9ans</location></icecast>";
    let (_, c) = import(&decode(latin).unwrap());
    assert_eq!(c.server.location.as_deref(), Some("Orléans"));
    assert_eq!(
        decode(&vec![b' '; MAX_SIZE + 1]).unwrap_err(),
        ImportError::TooLarge
    );
}

#[test]
fn values_the_server_would_refuse_are_left_out() {
    let (i, c) = import(&icecast(
        "<limits><clients>many</clients><header-timeout>0</header-timeout><source-timeout>-5</source-timeout></limits>\
         <mount><mount-name>/x</mount-name><stream-url>not a url</stream-url><mp3-metadata-interval>1</mp3-metadata-interval>\
         <max-listeners>99999</max-listeners></mount>\
         <mount><mount-name>/admin</mount-name></mount><mount><mount-name>/a/../b</mount-name></mount>",
    ));
    assert_eq!(c.mounts.len(), 1);
    assert_eq!(c.mounts[0].settings.icy_url, None);
    for word in [
        "clients",
        "header-timeout",
        "source-timeout",
        "stream-url",
        "mp3-metadata-interval",
    ] {
        assert!(noted(&i, false, &[word]), "{word}: {:?}", i.notes);
    }
    // Above our default, which must not be what a mount is compared with.
    let (_, c) = import(&icecast(
        "<limits><clients>30000</clients></limits><mount><mount-name>/x</mount-name><max-listeners>25000</max-listeners></mount>",
    ));
    assert_eq!(
        (c.limits.max_listeners, c.limits.max_connections),
        (30_000, 30_000)
    );
    assert_eq!(c.mounts[0].settings.max_listeners, 25_000);
}

#[test]
fn environment_lines_read_the_same_in_a_shell() {
    for value in [
        "simple",
        "with space",
        "$HOME `id` \\n",
        "it's",
        "it's a \"relay\" $ecret `id` \\",
        "#x",
    ] {
        let line = write::environment_line("PW", value);
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{line}printf %s \"$PW\""))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), value, "{line}");
    }
}

#[test]
fn a_port_with_tls_never_becomes_a_plain_one() {
    let with = |socket: &str, certificate: &str| {
        import(&format!(
            "<icecast><listen-socket><port>8443</port>{socket}</listen-socket><paths><{certificate}>/c.pem</{certificate}></paths></icecast>"
        ))
    };
    for certificate in ["ssl-certificate", "tls-certificate"] {
        for on in [
            "<ssl>1</ssl>",
            "<ssl> Yes </ssl>",
            "<tls>1</tls>",
            "<tls>true</tls>",
            "<ssl>0</ssl><tls>on</tls>",
        ] {
            let (_, c) = with(on, certificate);
            assert_eq!(c.listen[0].address.to_string(), "0.0.0.0:8443", "{on}");
            assert_eq!(c.listen[0].tls, Tls::On, "{on}");
        }
    }
    for off in ["", "<ssl>0</ssl>", "<tls>no</tls>"] {
        let (_, c) = with(off, "ssl-certificate");
        assert_eq!(c.listen[0].address.to_string(), "0.0.0.0:8443", "{off}");
        assert_eq!(c.listen[0].tls, Tls::Off, "{off}");
    }
    for unknown in [
        "<tls>auto_x</tls>",
        "<ssl>2</ssl>",
        "<tls-mode>x</tls-mode>",
        "<ssl>1</ssl><tls>?</tls>",
    ] {
        let (i, c) = with(unknown, "ssl-certificate");
        assert!(noted(&i, true, &["8443", "left out", "TLS"]), "{unknown}");
        // And what is there instead isn't open to everybody.
        let all: Vec<_> = c.listen.iter().map(|l| l.address.to_string()).collect();
        assert_eq!(all, ["127.0.0.1:8000"], "{unknown}");
    }
    let (_, c) = import("<icecast/>");
    assert_eq!(c.listen[0].address.to_string(), "0.0.0.0:8000");
}
