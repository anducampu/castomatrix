//! MPEG audio frames.

pub fn run(data: &[u8]) {
    crate::sync::check::<cmx_codec::mp3::Mpeg>(data);
}
