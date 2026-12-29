//! Paths of the REST API.

use cmx_api::{Endpoint, mount_url};
use cmx_core::path::check_path;

pub fn run(data: &[u8]) {
    let Ok(path) = std::str::from_utf8(data) else {
        return;
    };
    // Whatever it is taken for, a mount in it is a possible one.
    if let Some(mount) = Endpoint::find(path).and_then(|e| e.mount()) {
        assert!(mount != "/" && check_path(mount).is_ok(), "{mount}");
    }
    // Every possible mount can be reached.
    if path != "/" && check_path(path).is_ok() {
        let url = mount_url(path);
        assert_eq!(Endpoint::find(&url), Some(Endpoint::Mount(path)));
        for (part, expected) in [
            ("source", Endpoint::Source(path)),
            ("listeners", Endpoint::Listeners(path)),
            ("history", Endpoint::History(path)),
            ("metadata", Endpoint::Metadata(path)),
        ] {
            assert_eq!(Endpoint::find(&format!("{url}/{part}")), Some(expected));
        }
    }
}
