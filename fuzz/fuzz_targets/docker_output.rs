#![no_main]

use libfuzzer_sys::fuzz_target;
use qalaa_core::backup::spec::valid_docker_name;
use qalaa_core::cleanup::{
    parse_containers, parse_images, parse_inventory, parse_system_df, parse_volumes, ContainerRow,
    ImageRow,
};

fn lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// The same shape the removal commands in qalaa-ssh insist on before they build a command.
fn image_id_ok(id: &str) -> bool {
    id.strip_prefix("sha256:").is_some_and(lower_hex64)
}

fn check_images(rows: &[ImageRow]) {
    for r in rows {
        assert!(image_id_ok(&r.id), "image id {:?}", r.id);
    }
}

fn check_containers(rows: &[ContainerRow]) {
    for c in rows {
        assert!(lower_hex64(&c.id), "container id {:?}", c.id);
        assert!(valid_docker_name(&c.name), "container name {:?}", c.name);
        assert!(c.image_id.is_empty() || image_id_ok(&c.image_id));
    }
}

fn check_volumes(names: &[String]) {
    for v in names {
        assert!(valid_docker_name(v), "volume {v:?}");
    }
}

// Whatever a server prints, nothing odd reaches a command.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = parse_system_df(text);
    check_images(&parse_images(text));
    check_containers(&parse_containers(text));
    check_volumes(&parse_volumes(text));
    let inv = parse_inventory(text);
    check_images(&inv.images);
    check_containers(&inv.containers);
    check_volumes(&inv.volumes);
});
