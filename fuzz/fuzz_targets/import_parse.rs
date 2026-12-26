#![no_main]

use libfuzzer_sys::fuzz_target;

// The importer reads an export from another panel: it must answer, never panic.
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = qalaa_core::apps::import::parse(text);
    }
});
