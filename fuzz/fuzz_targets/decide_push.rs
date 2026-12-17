#![no_main]

use libfuzzer_sys::fuzz_target;
use qalaa_core::build::{decide_push, Branch, PushDecision};

// The fields production reads. Other fields are skipped without checking their escapes,
// so a strict `Value` parse would reject bodies that production rightly accepts.
#[derive(serde::Deserialize)]
struct Fields {
    #[serde(rename = "ref")]
    git_ref: String,
    after: String,
}

fn is_full_lower_hex(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// A build decision always names a full lowercase commit id, on the configured branch only.
fuzz_target!(|data: &[u8]| {
    let main = Branch::parse("main").expect("fixed branch is valid");
    let other = Branch::parse("release/x").expect("fixed branch is valid");
    let (on_main, on_other) = (decide_push(data, &main), decide_push(data, &other));

    // One payload carries one ref, so it can never ask for both branches.
    assert!(
        !(matches!(on_main, PushDecision::Build(_)) && matches!(on_other, PushDecision::Build(_)))
    );
    for (decision, branch) in [(&on_main, "main"), (&on_other, "release/x")] {
        let PushDecision::Build(sha) = decision else {
            continue;
        };
        assert!(is_full_lower_hex(sha.as_str()));
        let body: Fields = serde_json::from_slice(data).expect("a Build body holds both fields");
        assert_eq!(body.git_ref, format!("refs/heads/{branch}"));
        assert_eq!(body.after, sha.as_str());
    }
});
