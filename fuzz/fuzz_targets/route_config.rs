#![no_main]

use libfuzzer_sys::fuzz_target;
use qalaa_core::proxy::config::{RouteConfig, MAX_FILE_BYTES};

// The proxy keeps its old routes when a file is bad, so a parse must answer and never panic.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(cfg) = RouteConfig::parse(text) else {
        return;
    };
    assert!(cfg.validate().is_ok());
    let rendered = cfg.render();
    // A short address such as `10.0.0.1` is written back as `10.0.0.1/32`, which can push a
    // file at the size limit over it; the panel never writes such a file.
    if rendered.len() <= MAX_FILE_BYTES {
        let again = RouteConfig::parse(&rendered).expect("a rendered config parses");
        assert!(cfg.same_routes(&again));
    }
});
