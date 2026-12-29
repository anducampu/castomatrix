//! The PROXY protocol header, read as the server does: exactly as much as the parser asks for, so
//! that nothing of the request behind it is taken.

use cmx_icy::proxy::{Progress, Version, parse};

/// More than any header we accept.
const MOST: usize = 8 * 1024;

pub fn run(data: &[u8]) {
    for version in [Version::V1, Version::V2] {
        let mut have = 0;
        while let Ok(Progress::Need(n)) = parse(version, &data[..have]) {
            assert!(n > 0, "asks for nothing");
            assert!(have + n <= MOST, "asks for too much");
            if have + n > data.len() {
                break;
            }
            // A part of it may come first.
            let part = have + n / 2;
            if let Ok(Progress::Need(rest)) = parse(version, &data[..part]) {
                assert!(rest > 0 && part + rest <= MOST);
            }
            have += n;
        }
    }
}
