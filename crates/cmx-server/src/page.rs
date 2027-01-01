//! `GET /`: the HTML status page (spec "Web interface and player", layer 1): server-rendered,
//! readable without JavaScript, mobile-first, dark mode following the system setting. With
//! JavaScript, titles update by polling `status-json.xsl`: one short request for all mounts.
//! (A push stream per mount would use up the six connections a browser opens per site, across
//! all its tabs, and places of `limits.max_listeners`.)
//!
//! Titles and everything a source announces are untrusted (song titles have been an XSS vector
//! in Icecast status pages): every value is HTML-escaped here, the script inserts text only
//! with `textContent`, and a Content-Security-Policy with a fresh nonce per response allows no
//! other script or style. Links are relative or `http(s):` only.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::SystemTime;

use cmx_icy::request::{Method, RequestHead};

use crate::conn::Ctx;
use crate::mounts::{Announced, MountRuntime, SourceInfo};
use crate::response::{self, SERVER};

/// Seconds between title updates.
const POLL_SECS: u32 = 5;

/// Escapes text for HTML element content and quoted attribute values.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A path on this site. Browsers read `\` as `/`, so `/\host` is another site like `//host`.
fn is_site_path(url: &str) -> bool {
    url.starts_with('/') && !url.starts_with("//") && !url.contains('\\')
}

/// `url` if it is safe as a link target: `http(s):` or a same-site path.
fn safe_link(url: &str) -> Option<&str> {
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    let ok = lower.starts_with("https://") || lower.starts_with("http://") || is_site_path(url);
    ok.then_some(url)
}

/// A human codec name for a `Content-Type` and Ogg subtype.
fn codec(content_type: &str, subtype: Option<&str>) -> String {
    if let Some(s) = subtype {
        return format!("{s} (Ogg)");
    }
    match content_type {
        "audio/mpeg" => "MP3".to_owned(),
        "audio/aac" | "audio/aacp" => "AAC".to_owned(),
        "audio/flac" => "FLAC".to_owned(),
        other => other.to_owned(),
    }
}

const STYLE: &str = r#"
:root { color-scheme: light dark; --bg:#f6f6f4; --fg:#1b1b1b; --muted:#5d5d5d; --card:#fff; --line:#ddd; --accent:#0b5cad; --live:#127a3a; }
@media (prefers-color-scheme: dark) { :root { --bg:#121212; --fg:#ececec; --muted:#a4a4a4; --card:#1d1d1d; --line:#333; --accent:#6db3ff; --live:#4cc27a; } }
* { box-sizing: border-box; }
body { margin:0; font:16px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; background:var(--bg); color:var(--fg); }
header, main, footer { max-width:48rem; margin:0 auto; padding:1rem; }
h1 { font-size:1.5rem; margin:.5rem 0 0; }
.mounts { list-style:none; padding:0; margin:0; display:grid; gap:1rem; }
.mount { background:var(--card); border:1px solid var(--line); border-radius:.75rem; padding:1rem; display:grid; gap:.25rem; grid-template-columns:1fr auto; }
.mount h2 { font-size:1.15rem; margin:0; overflow-wrap:anywhere; }
.state { font-size:.85rem; font-weight:600; align-self:start; }
.state.live { color:var(--live); }
.state.off { color:var(--muted); }
.now { grid-column:1 / -1; font-size:1.05rem; overflow-wrap:anywhere; }
.now:empty::before { content:"—"; color:var(--muted); }
.meta, .desc { grid-column:1 / -1; color:var(--muted); font-size:.9rem; margin:0; overflow-wrap:anywhere; }
.art { grid-column:1 / -1; max-width:8rem; border-radius:.5rem; }
a { color:var(--accent); }
footer { color:var(--muted); font-size:.85rem; }
"#;

/// Updates titles; text only (`textContent`), never HTML. Nothing while the tab is hidden,
/// and never two requests at once.
const SCRIPT: &str = r#"
(() => {
  if (!("fetch" in window)) return;
  const cards = new Map();
  for (const c of document.querySelectorAll(".mount[data-live]")) {
    cards.set(c.dataset.mount, c.querySelector(".now"));
  }
  if (!cards.size) return;
  let busy = false;
  const update = async () => {
    if (busy || document.hidden) return;
    busy = true;
    try {
      const r = await fetch("/status-json.xsl", { cache: "no-store", signal: AbortSignal.timeout(10000) });
      const source = (await r.json()).icestats.source || [];
      for (const s of Array.isArray(source) ? source : [source]) {
        const now = cards.get(new URL(s.listenurl, location.href).pathname);
        const title = s.title || "";
        if (now && now.textContent !== title) now.textContent = title;
      }
    } catch (_) {}
    busy = false;
  };
  setInterval(update, POLL_SECS * 1000);
  document.addEventListener("visibilitychange", update);
})();
"#;

fn card(out: &mut String, m: &MountRuntime, station: &str) {
    let info = m.live_info();
    let none = SourceInfo::default();
    let source = info.as_ref().map_or(&none, |i| &i.source);
    let mc = m.config();
    let a = Announced::new(&mc.settings, source, station);
    let path = escape(&m.path);
    let live = info.is_some();
    let _ = write!(
        out,
        "<li class=\"mount\" data-mount=\"{path}\"{}>\n<h2>{}</h2>",
        if live { " data-live" } else { "" },
        escape(a.name)
    );
    if live {
        out.push_str("<span class=\"state live\">● Live</span>\n");
    } else {
        out.push_str("<span class=\"state off\">Off air</span>\n");
    }
    let meta = m.metadata();
    let title = meta
        .as_ref()
        .map(|s| s.metadata.display_title())
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "<p class=\"now\" aria-live=\"polite\">{}</p>",
        if live { escape(&title) } else { String::new() }
    );
    if let Some(art) = meta
        .as_ref()
        .filter(|_| live)
        .and_then(|s| s.metadata.artwork_url.as_deref())
        .filter(|u| u.starts_with("https://") || is_site_path(u))
    {
        let _ = writeln!(
            out,
            "<img class=\"art\" src=\"{}\" alt=\"\" loading=\"lazy\" referrerpolicy=\"no-referrer\">",
            escape(art)
        );
    }
    if let Some(d) = a.description {
        let _ = writeln!(out, "<p class=\"desc\">{}</p>", escape(d));
    }
    let mut facts = Vec::new();
    if let Some(i) = &info {
        facts.push(escape(&codec(&i.content_type, i.subtype)));
        if let Some(br) = i.source.bitrate {
            facts.push(format!("{br} kbit/s"));
        }
    }
    if let Some(g) = a.genre {
        facts.push(escape(g));
    }
    let n = m.listeners();
    facts.push(format!("{n} listener{}", if n == 1 { "" } else { "s" }));
    if live {
        facts.push(format!("<a href=\"{path}\">Listen</a>"));
    }
    if let Some(url) = a.url.and_then(safe_link) {
        facts.push(format!(
            "<a href=\"{}\" rel=\"noopener noreferrer nofollow\">Website</a>",
            escape(url)
        ));
    }
    let _ = writeln!(out, "<p class=\"meta\">{}</p>\n</li>", facts.join(" · "));
}

/// The page body, with the mounts that `client` may listen to.
pub(crate) fn render(ctx: &Ctx, nonce: &str, client: Option<IpAddr>) -> String {
    let station = &ctx.cfg().server.name;
    let mut out = String::with_capacity(4096);
    let _ = write!(
        out,
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"color-scheme\" content=\"light dark\">\n\
         <link rel=\"icon\" href=\"data:,\">\n<title>{}</title>\n\
         <style nonce=\"{nonce}\">{STYLE}</style>\n</head>\n<body>\n<header><h1>{}</h1></header>\n\
         <main>\n<ul class=\"mounts\">\n",
        escape(station),
        escape(station)
    );
    for m in ctx.mounts.sorted() {
        if !crate::transport::listed(&m.config().settings, client) {
            continue;
        }
        card(&mut out, &m, station);
    }
    let _ = write!(
        out,
        "</ul>\n</main>\n<footer>Castomatrix {} · <a href=\"/status-json.xsl\">status JSON</a></footer>\n\
         <script nonce=\"{nonce}\">{}</script>\n</body>\n</html>\n",
        env!("CARGO_PKG_VERSION"),
        SCRIPT.replace("POLL_SECS", &POLL_SECS.to_string())
    );
    out
}

/// Answers `GET`/`HEAD /`.
pub(crate) fn answer(head: &RequestHead, ctx: &Ctx, client: Option<IpAddr>) -> Vec<u8> {
    let nonce = crate::sessions::new_id();
    let body = render(ctx, &nonce, client);
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; \
         connect-src 'self'; img-src https: 'self' data:; base-uri 'none'; form-action 'none'; \
         frame-ancestors 'none'"
    );
    let mut out = format!(
        "{} 200 OK\r\nServer: {SERVER}\r\nDate: {}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-cache\r\nConnection: close\r\n\
         Content-Security-Policy: {csp}\r\nX-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\r\n",
        head.version.as_str(),
        response::http_date(SystemTime::now()),
        body.len()
    );
    if head.method != Method::Head {
        out.push_str(&body);
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(
            escape(r#"<script>alert("x")</script> & 'y'"#),
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;y&#39;"
        );
        assert_eq!(escape("Ștefan – Crăciun"), "Ștefan – Crăciun");
    }

    #[test]
    fn links() {
        assert_eq!(
            safe_link("https://radio.example"),
            Some("https://radio.example")
        );
        assert_eq!(
            safe_link("HTTP://radio.example"),
            Some("HTTP://radio.example")
        );
        assert_eq!(safe_link("/about"), Some("/about"));
        assert_eq!(safe_link("/\\evil.example/x"), None);
        for bad in [
            "javascript:alert(1)",
            "JaVaScRiPt:x",
            "data:text/html,x",
            "//evil.example",
            "radio.example",
            "",
        ] {
            assert_eq!(safe_link(bad), None, "{bad}");
        }
    }

    #[test]
    fn codec_names() {
        assert_eq!(codec("audio/mpeg", None), "MP3");
        assert_eq!(codec("audio/ogg", Some("Opus")), "Opus (Ogg)");
        assert_eq!(codec("audio/flac", None), "FLAC");
        assert_eq!(codec("application/x-thing", None), "application/x-thing");
    }
}
