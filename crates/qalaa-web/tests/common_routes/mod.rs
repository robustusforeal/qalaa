//! Axum cannot list its routes, so the route tests read them from the source: every
//! `.route(` under `src/web` counts, whichever feature registers it.

use std::path::Path;

const WEB: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/web");

/// The source before its tests: a test may mention `.route(` in a string.
fn code(path: &Path) -> String {
    let src = std::fs::read_to_string(path).unwrap();
    src.split("#[cfg(test)]").next().unwrap().to_owned()
}

fn walk(dir: &Path, out: &mut String) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            walk(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs")
            && p != Path::new(WEB).join("mod.rs")
            && p != Path::new(WEB).join("api.rs")
        {
            out.push_str(&code(&p));
        }
    }
}

/// The parts of `web/mod.rs`: what `routes` registers itself, and `hook_routes`.
fn root() -> (String, String) {
    let src = code(&Path::new(WEB).join("mod.rs"));
    let (panel, rest) = src.split_once("pub fn hook_routes").unwrap();
    let hooks = rest.split("pub fn app(").next().unwrap();
    (panel.to_owned(), hooks.to_owned())
}

/// The routes behind the session and CSRF middleware.
pub fn panel() -> String {
    let mut out = root().0;
    walk(Path::new(WEB), &mut out);
    out
}

/// The routes outside it.
#[allow(dead_code)]
pub fn hooks() -> String {
    root().1
}

/// `/api/v1`, without that prefix.
pub fn api() -> String {
    code(&Path::new(WEB).join("api.rs"))
}

/// `(path, handlers)` of each `.route(` call in `src`.
pub fn calls(src: &str) -> Vec<(String, String)> {
    src.match_indices(".route(")
        .map(|(at, m)| {
            let open = at + m.len() - 1;
            let mut depth = 0usize;
            let mut in_str = false;
            let end = src[open..]
                .char_indices()
                .find_map(|(i, c)| {
                    match c {
                        '"' => in_str = !in_str,
                        '(' if !in_str => depth += 1,
                        ')' if !in_str => {
                            depth -= 1;
                            if depth == 0 {
                                return Some(open + i);
                            }
                        }
                        _ => {}
                    }
                    None
                })
                .expect("closing parenthesis of a route");
            let (_, rest) = src[open..=end].split_once('"').expect("route path");
            let (path, handlers) = rest.split_once('"').expect("route path end");
            (path.to_owned(), handlers.to_owned())
        })
        .collect()
}

/// Whether the handlers of a route include `verb(`.
pub fn has(handlers: &str, verb: &str) -> bool {
    handlers
        .match_indices(&format!("{verb}("))
        .any(|(i, _)| !handlers[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
}
