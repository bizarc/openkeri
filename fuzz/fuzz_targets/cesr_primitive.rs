#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| openkeri_fuzz::targets::cesr_primitive(data));
