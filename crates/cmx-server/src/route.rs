//! Request routing by method, path and the listener's roles (spec "Network listeners").
//!
//! A route the listener's roles don't allow answers `404`, exactly like a path that doesn't
//! exist, so a public listener does not reveal that admin or source endpoints are reachable
//! elsewhere.

use cmx_core::config::{AuthMethod, Config, ListenConfig, Role};
use cmx_icy::request::Method;

/// Where a request goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// `GET /`: the HTML status page.
    StatusPage,
    /// `GET /status-json.xsl`: Icecast-compatible status JSON.
    StatusJson,
    /// `GET /healthz` or `/readyz`.
    Health { ready: bool },
    /// `GET /metrics`: Prometheus.
    Metrics,
    /// `/admin/...` (for example `updinfo`).
    Admin { endpoint: String },
    /// `/api/...`.
    Api { path: String },
    /// `GET`/`HEAD` on a mount: a listener.
    Listen { mount: String },
    /// `PUT`/`SOURCE` on a mount: a source.
    Source { mount: String },
    /// `/<mount>/metadata` (SSE) or `/<mount>/metadata.json` (snapshot).
    MountMetadata { mount: String, snapshot: bool },
    /// `/auth/session`: a web player brings its token and gets a cookie.
    AuthSession,
    /// `OPTIONS` on a mount's JSON channel (CORS preflight).
    Preflight { path: String },
    /// `OPTIONS` on a mount itself: `allow` is what it takes here.
    MountOptions { allow: &'static str },
}

/// Why a request has no route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteError {
    /// No such path, or not on this listener.
    NotFound,
    /// The path exists here, the method doesn't.
    MethodNotAllowed { allow: &'static str },
}

const GET_HEAD: &[Method] = &[Method::Get, Method::Head];
const GET_HEAD_OPTIONS: &[Method] = &[Method::Get, Method::Head, Method::Options];

fn allow_header(methods: &[Method]) -> &'static str {
    match methods {
        [Method::Get, Method::Head] => "GET, HEAD",
        [Method::Get, Method::Head, Method::Options] => "GET, HEAD, OPTIONS",
        [Method::Get, Method::Post] => "GET, POST",
        [Method::Post, Method::Delete, Method::Options] => "POST, DELETE, OPTIONS",
        [Method::Get] => "GET",
        [Method::Put, Method::Source] => "PUT, SOURCE",
        [Method::Put, Method::Source, Method::Options] => "PUT, SOURCE, OPTIONS",
        _ => "GET, HEAD, PUT, SOURCE, OPTIONS",
    }
}

/// Routes a request with an already-checked path (`cmx_core::path::check_path`).
pub fn route(
    method: Method,
    path: &str,
    cfg: &Config,
    listener: &ListenConfig,
) -> Result<Route, RouteError> {
    let has = |role| listener.has(role);
    let check = |ok_role: bool, methods: &'static [Method], route: Route| {
        if !ok_role {
            Err(RouteError::NotFound)
        } else if methods.contains(&method) {
            Ok(route)
        } else {
            Err(RouteError::MethodNotAllowed {
                allow: allow_header(methods),
            })
        }
    };

    match path {
        "/" => return check(has(Role::Listeners), GET_HEAD, Route::StatusPage),
        "/status-json.xsl" => return check(has(Role::Listeners), GET_HEAD, Route::StatusJson),
        // Health checks are answered on every listener, for load balancers.
        "/healthz" => return check(true, GET_HEAD, Route::Health { ready: false }),
        "/readyz" => return check(true, GET_HEAD, Route::Health { ready: true }),
        // Only if it is of any use.
        "/auth/session" => {
            let used = cfg.mounts.iter().any(|m| m.takes(AuthMethod::Token));
            return check(
                used && has(Role::Listeners),
                &[Method::Post, Method::Delete, Method::Options],
                Route::AuthSession,
            );
        }
        "/metrics" => return check(has(Role::Metrics), &[Method::Get], Route::Metrics),
        _ => {}
    }
    if let Some(endpoint) = path.strip_prefix("/admin/") {
        return check(
            has(Role::Admin),
            &[Method::Get, Method::Post],
            Route::Admin {
                endpoint: endpoint.to_owned(),
            },
        );
    }
    if path.starts_with("/api/") {
        // Source credentials may update metadata (spec "Sending metadata"), so the metadata
        // endpoint is also reachable on `sources` listeners.
        let titles = matches!(method, Method::Post | Method::Patch | Method::Delete)
            && path.starts_with("/api/v1/mounts/")
            && path.ends_with("/metadata");
        if !(has(Role::Api) || has(Role::Sources) && titles) {
            return Err(RouteError::NotFound);
        }
        // Which methods an endpoint has is in `cmx-api`.
        return Ok(Route::Api {
            path: path.to_owned(),
        });
    }
    if let Some(mount) = cfg.mount(path) {
        let mount = mount.path.clone();
        return match method {
            Method::Get | Method::Head => {
                check(has(Role::Listeners), GET_HEAD, Route::Listen { mount })
            }
            Method::Put | Method::Source => check(
                has(Role::Sources),
                &[Method::Put, Method::Source],
                Route::Source { mount },
            ),
            Method::Options | Method::Post | Method::Delete | Method::Patch => {
                let methods: &'static [Method] = match (has(Role::Listeners), has(Role::Sources)) {
                    (true, true) => &[
                        Method::Get,
                        Method::Head,
                        Method::Put,
                        Method::Source,
                        Method::Options,
                    ],
                    (true, false) => GET_HEAD_OPTIONS,
                    (false, true) => &[Method::Put, Method::Source, Method::Options],
                    (false, false) => return Err(RouteError::NotFound),
                };
                if method == Method::Options {
                    return Ok(Route::MountOptions {
                        allow: allow_header(methods),
                    });
                }
                Err(RouteError::MethodNotAllowed {
                    allow: allow_header(methods),
                })
            }
        };
    }
    for (suffix, snapshot) in [("/metadata", false), ("/metadata.json", true)] {
        if let Some(mount) = path.strip_suffix(suffix).and_then(|m| cfg.mount(m)) {
            let route = if method == Method::Options {
                Route::Preflight {
                    path: path.to_owned(),
                }
            } else {
                Route::MountMetadata {
                    mount: mount.path.clone(),
                    snapshot,
                }
            };
            return check(has(Role::Listeners), GET_HEAD_OPTIONS, route);
        }
    }
    Err(RouteError::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config::parse(
            r#"
            [[listen]]
            address = "127.0.0.1:8080"
            roles = ["listeners", "api"]
            [[listen]]
            address = "127.0.0.1:8000"
            roles = ["sources", "admin"]
            [[listen]]
            address = "127.0.0.1:9100"
            roles = ["metrics"]
            [[mount]]
            path = "/live"
        "#,
        )
        .unwrap()
    }

    fn r(method: Method, path: &str, listener: usize) -> Result<Route, RouteError> {
        let c = cfg();
        route(method, path, &c, &c.listen[listener])
    }

    const PUBLIC: usize = 0;
    const INGEST: usize = 1;
    const METRICS: usize = 2;

    #[test]
    fn listener_routes_on_public_listener() {
        assert_eq!(r(Method::Get, "/", PUBLIC), Ok(Route::StatusPage));
        assert_eq!(
            r(Method::Head, "/status-json.xsl", PUBLIC),
            Ok(Route::StatusJson)
        );
        assert_eq!(
            r(Method::Get, "/live", PUBLIC),
            Ok(Route::Listen {
                mount: "/live".into()
            })
        );
        assert_eq!(
            r(Method::Get, "/live/metadata.json", PUBLIC),
            Ok(Route::MountMetadata {
                mount: "/live".into(),
                snapshot: true
            })
        );
        assert_eq!(
            r(Method::Options, "/live/metadata", PUBLIC),
            Ok(Route::Preflight {
                path: "/live/metadata".into()
            })
        );
    }

    #[test]
    fn roles_hide_routes_as_not_found() {
        assert_eq!(r(Method::Put, "/live", PUBLIC), Err(RouteError::NotFound));
        assert_eq!(
            r(Method::Get, "/admin/metadata", PUBLIC),
            Err(RouteError::NotFound)
        );
        assert_eq!(
            r(Method::Get, "/metrics", PUBLIC),
            Err(RouteError::NotFound)
        );
        assert_eq!(r(Method::Get, "/live", INGEST), Err(RouteError::NotFound));
        assert_eq!(r(Method::Get, "/", INGEST), Err(RouteError::NotFound));
        assert_eq!(r(Method::Get, "/live", METRICS), Err(RouteError::NotFound));
    }

    #[test]
    fn source_and_admin_routes_on_ingest_listener() {
        for m in [Method::Put, Method::Source] {
            assert_eq!(
                r(m, "/live", INGEST),
                Ok(Route::Source {
                    mount: "/live".into()
                })
            );
        }
        assert_eq!(
            r(Method::Get, "/admin/metadata", INGEST),
            Ok(Route::Admin {
                endpoint: "metadata".into()
            })
        );
        assert_eq!(
            r(Method::Put, "/unknown", INGEST),
            Err(RouteError::NotFound)
        );
    }

    #[test]
    fn metadata_api_is_reachable_with_source_role() {
        let p = "/api/v1/mounts/live/metadata";
        for method in [Method::Post, Method::Patch, Method::Delete] {
            assert!(matches!(r(method, p, INGEST), Ok(Route::Api { .. })));
            assert!(matches!(r(method, p, PUBLIC), Ok(Route::Api { .. })));
        }
        for (method, path) in [
            (Method::Get, p),
            (Method::Delete, "/api/v1/mounts/live/source"),
        ] {
            assert_eq!(r(method, path, INGEST), Err(RouteError::NotFound));
        }
        assert_eq!(
            r(Method::Get, "/api/v1/mounts", INGEST),
            Err(RouteError::NotFound),
            "only titles on a sources listener"
        );
    }

    #[test]
    fn health_everywhere_metrics_only_on_metrics() {
        for l in [PUBLIC, INGEST, METRICS] {
            assert_eq!(
                r(Method::Get, "/healthz", l),
                Ok(Route::Health { ready: false })
            );
        }
        assert_eq!(r(Method::Get, "/metrics", METRICS), Ok(Route::Metrics));
    }

    #[test]
    fn wrong_methods_get_405_with_allow() {
        assert_eq!(
            r(Method::Post, "/", PUBLIC),
            Err(RouteError::MethodNotAllowed { allow: "GET, HEAD" })
        );
        assert_eq!(
            r(Method::Post, "/live", PUBLIC),
            Err(RouteError::MethodNotAllowed {
                allow: "GET, HEAD, OPTIONS"
            })
        );
        assert_eq!(
            r(Method::Head, "/metrics", METRICS),
            Err(RouteError::MethodNotAllowed { allow: "GET" })
        );
        assert_eq!(
            r(Method::Post, "/live", INGEST),
            Err(RouteError::MethodNotAllowed {
                allow: "PUT, SOURCE, OPTIONS"
            })
        );
        assert_eq!(r(Method::Get, "/nope", PUBLIC), Err(RouteError::NotFound));
    }
}
