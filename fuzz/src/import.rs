//! `castomatrix import`: whatever the file holds, the new config is one the server takes.

use std::path::Path;

use cmx_cli::import::{ImportError, Options, convert, decode};

pub fn run(data: &[u8]) {
    let Ok(text) = decode(data) else {
        return;
    };
    let mounts = ["/live".to_owned(), "/premium".to_owned()];
    for (mounts, relay_from) in [(&[][..], None), (&mounts[..], Some("http://old:8000"))] {
        let result = convert(
            &text,
            &Options {
                mounts,
                status: None,
                relay_from,
                secrets_file: Path::new("/etc/castomatrix/secrets.toml"),
            },
        );
        match result {
            // `convert` has read the new config back with the server's own parser.
            Err(e @ ImportError::Output(_)) => panic!("{e}"),
            Err(_) => {}
            Ok(new) => {
                let mut names: Vec<_> = new
                    .secrets
                    .iter()
                    .chain(&new.environment)
                    .map(|s| &s.name)
                    .collect();
                names.sort();
                assert!(names.windows(2).all(|w| w[0] != w[1]), "a name used twice");
            }
        }
    }
}
