//! Request and mount path rules, shared by config validation and the HTTP front end.

use thiserror::Error;

/// Longest accepted request path, in bytes.
pub const MAX_PATH: usize = 255;

/// Why a path is unsafe to route.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathError {
    /// Longer than [`MAX_PATH`].
    #[error("path longer than {MAX_PATH} bytes")]
    TooLong,
    /// A byte outside the allowed set.
    #[error("path contains a character outside A-Z a-z 0-9 . _ ~ - /")]
    BadCharacter,
    /// An empty, `.` or `..` segment.
    #[error("path contains an empty, '.' or '..' segment")]
    BadSegment,
}

/// Checks that a path is safe to route: at most [`MAX_PATH`] bytes, only
/// `A–Z a–z 0–9 . _ ~ - /`, and no empty, `.` or `..` segments (so no `//`, no trailing `/`,
/// no traversal, no percent-encoding tricks). `/` alone is allowed.
///
/// Observed: Icecast 2.4.4 closes the connection without a reply on such paths; Castomatrix
/// answers `400` so clients and operators can see why.
pub fn check_path(path: &str) -> Result<(), PathError> {
    if path.len() > MAX_PATH {
        return Err(PathError::TooLong);
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-' | b'/'))
    {
        return Err(PathError::BadCharacter);
    }
    if path == "/" {
        return Ok(());
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Err(PathError::BadSegment);
    };
    if rest
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(PathError::BadSegment);
    }
    Ok(())
}

/// Paths the server answers itself; a mount may not use them (or the `/metadata`
/// sub-paths) because it would shadow or be shadowed by them.
pub fn reserved_reason(path: &str) -> Option<&'static str> {
    const EXACT: [&str; 5] = ["/", "/status-json.xsl", "/healthz", "/readyz", "/metrics"];
    if EXACT.contains(&path) {
        Some("is a built-in endpoint")
    } else if path == "/admin" || path.starts_with("/admin/") {
        Some("is under /admin")
    } else if path == "/api" || path.starts_with("/api/") {
        Some("is under /api")
    } else if path == "/auth" || path.starts_with("/auth/") {
        Some("is under /auth")
    } else if path.ends_with("/metadata") || path.ends_with("/metadata.json") {
        Some("ends in /metadata or /metadata.json, which are a mount's metadata channels")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_paths() {
        for ok in [
            "/",
            "/live",
            "/live.mp3",
            "/a/b",
            "/admin/metadata",
            "/x_y~z-1.ogg",
        ] {
            assert_eq!(check_path(ok), Ok(()), "{ok}");
        }
        for (bad, err) in [
            ("/../etc/passwd", PathError::BadSegment),
            ("/a/./b", PathError::BadSegment),
            ("/a//b", PathError::BadSegment),
            ("//a", PathError::BadSegment),
            ("/live/", PathError::BadSegment),
            ("/a/..", PathError::BadSegment),
            ("live", PathError::BadSegment),
            ("", PathError::BadSegment),
            ("/a%2e%2e", PathError::BadCharacter),
            ("/a b", PathError::BadCharacter),
            ("/a\\b", PathError::BadCharacter),
            ("/caf\u{e9}", PathError::BadCharacter),
            ("/a\u{0}", PathError::BadCharacter),
        ] {
            assert_eq!(check_path(bad), Err(err), "{bad:?}");
        }
        assert_eq!(check_path(&format!("/{}", "a".repeat(254))), Ok(()));
        assert_eq!(
            check_path(&format!("/{}", "a".repeat(255))),
            Err(PathError::TooLong)
        );
    }

    #[test]
    fn reserved_paths() {
        for p in [
            "/",
            "/status-json.xsl",
            "/metrics",
            "/admin",
            "/admin/metadata",
            "/api/v1",
            "/auth/session",
            "/live/metadata",
            "/live/metadata.json",
        ] {
            assert!(reserved_reason(p).is_some(), "{p}");
        }
        for p in [
            "/live",
            "/administrator",
            "/author",
            "/apiary",
            "/metadata-show",
            "/live.mp3",
        ] {
            assert!(reserved_reason(p).is_none(), "{p}");
        }
    }
}
