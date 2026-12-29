//! AAC in ADTS frames.

pub fn run(data: &[u8]) {
    crate::sync::check::<cmx_codec::adts::Adts>(data);
}
