#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| cmx_fuzz::listen_key::run(data));
