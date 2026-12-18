#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| openkeri_fuzz::targets::small_parsers(data));
