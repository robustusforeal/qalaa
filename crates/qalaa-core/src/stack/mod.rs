//! Stacks: several services deployed from one compose file with `docker compose` on the
//! server. Nothing here touches a server or the database.
//!
//! The pasted text is never run. It is parsed, every key is checked against an ALLOW-list
//! (an unknown key is refused, not ignored), and the panel writes a new file from what it
//! understood. That file is what is stored and what `docker compose` gets, so a key the
//! checks do not know can not reach Docker. The same check runs again before every deploy.
//!
//! What a stack can not do, by design: run privileged or add capabilities, use devices, share
//! the host's network, process or IPC namespaces, change security options, publish host
//! ports (a domain is routed to a service through the proxy instead), mount the Docker
//! socket, mount a host path outside `/srv/qalaa/stacks/<app>`, or build an image. Secrets
//! are not written in the file: an `environment` value may refer to an app secret as
//! `${NAME}`, and the value is passed to compose from a mode-600 file on the server.
//!
//! "Redeploy only recreates changed services" is `docker compose up -d`: it compares each
//! service's configuration with the running container and recreates only the ones that
//! differ. The file written here is the same bytes for the same input (sorted keys, fixed
//! order), so an unchanged service has an unchanged configuration.

#[cfg(feature = "db")]
pub mod store;

use std::collections::{BTreeMap, BTreeSet};

use yaml_serde::{Mapping, Value};

use crate::limits::within_size;
use crate::volumes::parse_mount_path;

/// Every i18n key a refusal can carry. A test checks that each one exists in both catalogs.
pub const ERROR_KEYS: &[&str] = &[
    "stack.refused.yaml",
    "stack.refused.too_big",
    "stack.refused.shape",
    "stack.refused.key",
    "stack.refused.host_access",
    "stack.refused.network",
    "stack.refused.ports",
    "stack.refused.build",
    "stack.refused.env_file",
    "stack.refused.services",
    "stack.refused.service_name",
    "stack.refused.image",
    "stack.refused.value",
    "stack.refused.dollar",
    "stack.refused.bind",
    "stack.refused.docker_socket",
    "stack.refused.path",
    "stack.refused.volume",
    "stack.refused.depends",
];

/// The biggest pasted file, and the most services in one stack.
pub const MAX_BYTES: usize = 64 * 1024;
pub const MAX_SERVICES: usize = 20;

/// Why a file was refused: an i18n key and what it is about (a path such as
/// `services.web.privileged`), for the page to show after the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub key: &'static str,
    pub detail: String,
}

fn no(key: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal {
        key,
        detail: detail.into(),
    }
}

/// The compose project of an app, and the container of one of its services. The container
/// name is set by the panel, so the proxy can reach it by name on the `qalaa` network.
pub fn project_name(app: &str) -> String {
    format!("qalaa-stack-{app}")
}

pub fn container_name(app: &str, service: &str) -> String {
    format!("qalaa-stack-{app}-{service}")
}

/// The only host directory a stack may mount from.
pub fn bind_base(app: &str) -> String {
    format!("/srv/qalaa/stacks/{app}")
}

/// A service name: lowercase letters, digits and `-`, starting with a letter.
pub fn valid_service(s: &str) -> bool {
    (1..=30).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The result of a successful check: the file the panel wrote, and the service names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub yaml: String,
    pub services: Vec<String>,
}

const TOP_ALLOWED: &[&str] = &["services", "volumes", "version"];
const SERVICE_ALLOWED: &[&str] = &[
    "image",
    "entrypoint",
    "command",
    "working_dir",
    "user",
    "restart",
    "read_only",
    "expose",
    "environment",
    "healthcheck",
    "depends_on",
    "volumes",
];

fn s(v: &str) -> Value {
    Value::String(v.to_owned())
}

/// A key that is not on the allow-list. The ones that matter most get their own message.
fn refuse_key(scope: &str, key: &str) -> Refusal {
    let k = match key {
        "privileged" | "cap_add" | "devices" | "security_opt" | "userns_mode" | "pid" | "ipc" => {
            "stack.refused.host_access"
        }
        "network_mode" | "networks" => "stack.refused.network",
        "ports" => "stack.refused.ports",
        "build" => "stack.refused.build",
        "env_file" => "stack.refused.env_file",
        _ => "stack.refused.key",
    };
    no(k, format!("{scope}{key}"))
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(x) => Some(x.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn sane(x: &str) -> bool {
    x.len() <= 4096 && !x.contains('\0')
}

/// Text that compose would interpolate (`$NAME`, `${NAME}`) is refused outside `environment`
/// values: it would let a secret change a path, an image or a mount after the checks. `$$`
/// is a literal dollar sign and passes.
fn plain(x: &str, at: &str) -> Result<(), Refusal> {
    if !sane(x) {
        return Err(no("stack.refused.value", at));
    }
    let mut it = x.chars().peekable();
    while let Some(c) = it.next() {
        if c == '$' {
            if it.peek() == Some(&'$') {
                it.next();
            } else {
                return Err(no("stack.refused.dollar", at));
            }
        }
    }
    Ok(())
}

fn ident(x: &str) -> bool {
    x.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && x.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The variables a text refers to, and whether each has no default or modifier (so it must
/// exist). `Err` means a `$` that is neither `$$`, `$NAME` nor `${NAME...}`.
fn refs(x: &str) -> Result<Vec<(String, bool)>, ()> {
    let b = x.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' {
            i += 1;
            continue;
        }
        match b.get(i + 1) {
            Some(b'$') => i += 2,
            Some(b'{') => {
                let end = x[i + 2..].find('}').ok_or(())? + i + 2;
                let inner = &x[i + 2..end];
                let n = inner
                    .bytes()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                    .count();
                if !ident(&inner[..n]) {
                    return Err(());
                }
                out.push((inner[..n].to_owned(), n == inner.len()));
                i = end + 1;
            }
            Some(c) if c.is_ascii_alphabetic() || *c == b'_' => {
                let n = b[i + 1..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
                    .count();
                out.push((x[i + 1..i + 1 + n].to_owned(), true));
                i += 1 + n;
            }
            _ => return Err(()),
        }
    }
    Ok(out)
}

/// The secrets a deploy needs: every `${NAME}` of the file that has no default.
pub fn required_vars(yaml: &str) -> Vec<String> {
    let set: BTreeSet<String> = refs(yaml)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(n, required)| required.then_some(n))
        .collect();
    set.into_iter().collect()
}

fn parse(text: &str) -> Result<Mapping, Refusal> {
    let Some(data) = within_size(text.as_bytes(), MAX_BYTES) else {
        return Err(no(
            "stack.refused.too_big",
            format!("{} KiB", MAX_BYTES / 1024),
        ));
    };
    let mut v: Value =
        yaml_serde::from_slice(data).map_err(|e| no("stack.refused.yaml", e.to_string()))?;
    // Anchors with `<<` are common in compose files: resolve them before checking.
    v.apply_merge()
        .map_err(|e| no("stack.refused.yaml", e.to_string()))?;
    match v {
        Value::Mapping(m) => Ok(m),
        _ => Err(no("stack.refused.shape", "")),
    }
}

/// An image reference as docker writes it: a name with an optional tag or digest. Plain
/// characters only, so nothing else can ride along.
fn valid_image(x: &str) -> bool {
    (1..=255).contains(&x.len())
        && x.starts_with(|c: char| c.is_ascii_alphanumeric())
        && x.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/:@-".contains(c))
}

fn words(v: &Value, at: &str) -> Result<Value, Refusal> {
    match v {
        Value::String(x) => {
            plain(x, at)?;
            Ok(s(x))
        }
        Value::Sequence(items) => {
            let mut o = Vec::new();
            for i in items {
                let x = text(i).ok_or_else(|| no("stack.refused.value", at))?;
                plain(&x, at)?;
                o.push(Value::String(x));
            }
            Ok(Value::Sequence(o))
        }
        _ => Err(no("stack.refused.value", at)),
    }
}

fn put_env(
    m: &mut BTreeMap<String, String>,
    at: &str,
    k: &str,
    val: Option<&str>,
) -> Result<(), Refusal> {
    let here = format!("{at}{k}");
    if k.len() > 128 || !ident(k) {
        return Err(no("stack.refused.value", here));
    }
    // A name without a value takes the app secret of the same name.
    let val = val.map_or_else(|| format!("${{{k}}}"), str::to_owned);
    if !sane(&val) {
        return Err(no("stack.refused.value", here));
    }
    refs(&val).map_err(|()| no("stack.refused.dollar", here.clone()))?;
    m.insert(k.to_owned(), val);
    Ok(())
}

fn check_env(v: &Value, at: &str) -> Result<Value, Refusal> {
    let mut m = BTreeMap::new();
    match v {
        Value::Mapping(map) => {
            for (k, x) in map {
                let k = k.as_str().ok_or_else(|| no("stack.refused.value", at))?;
                let val = match x {
                    Value::Null => None,
                    other => Some(text(other).ok_or_else(|| no("stack.refused.value", at))?),
                };
                put_env(&mut m, at, k, val.as_deref())?;
            }
        }
        Value::Sequence(items) => {
            for i in items {
                let line = i.as_str().ok_or_else(|| no("stack.refused.value", at))?;
                match line.split_once('=') {
                    Some((k, val)) => put_env(&mut m, at, k, Some(val))?,
                    None => put_env(&mut m, at, line, None)?,
                }
            }
        }
        _ => return Err(no("stack.refused.value", at)),
    }
    let mut out = Mapping::new();
    for (k, val) in m {
        out.insert(Value::String(k), Value::String(val));
    }
    Ok(Value::Mapping(out))
}

fn valid_duration(x: &str) -> bool {
    (2..=20).contains(&x.len())
        && x.starts_with(|c: char| c.is_ascii_digit())
        && x.ends_with(|c: char| c.is_ascii_alphabetic())
        && x.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
}

fn check_health(v: &Value, at: &str) -> Result<Value, Refusal> {
    let m = v
        .as_mapping()
        .ok_or_else(|| no("stack.refused.value", at))?;
    for (k, _) in m {
        let key = k.as_str().unwrap_or("?");
        if !["test", "interval", "timeout", "retries", "start_period"].contains(&key) {
            return Err(refuse_key(at, key));
        }
    }
    let bad = || no("stack.refused.value", format!("{at}healthcheck"));
    let list: Vec<String> = match m.get("test").ok_or_else(bad)? {
        Value::String(x) => vec!["CMD-SHELL".to_owned(), x.clone()],
        Value::Sequence(items) => items
            .iter()
            .map(text)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(bad)?,
        _ => return Err(bad()),
    };
    if !matches!(
        list.first().map(String::as_str),
        Some("CMD" | "CMD-SHELL" | "NONE")
    ) {
        return Err(bad());
    }
    for x in &list {
        plain(x, at)?;
    }
    let mut out = Mapping::new();
    out.insert(
        s("test"),
        Value::Sequence(list.iter().map(|x| s(x)).collect()),
    );
    for key in ["interval", "timeout"] {
        if let Some(x) = m.get(key) {
            let d = text(x).filter(|d| valid_duration(d)).ok_or_else(bad)?;
            out.insert(s(key), Value::String(d));
        }
    }
    if let Some(x) = m.get("retries") {
        let n = x.as_u64().filter(|n| *n <= 100).ok_or_else(bad)?;
        out.insert(s("retries"), Value::Number(n.into()));
    }
    if let Some(x) = m.get("start_period") {
        let d = text(x).filter(|d| valid_duration(d)).ok_or_else(bad)?;
        out.insert(s("start_period"), Value::String(d));
    }
    Ok(Value::Mapping(out))
}

fn check_depends(
    v: &Value,
    at: &str,
    me: &str,
    names: &BTreeSet<String>,
) -> Result<Value, Refusal> {
    let bad = |d: &str| no("stack.refused.depends", format!("{at}{d}"));
    let mut m: BTreeMap<String, &str> = BTreeMap::new();
    match v {
        Value::Sequence(items) => {
            for i in items {
                let n = i.as_str().ok_or_else(|| bad("?"))?;
                m.insert(n.to_owned(), "service_started");
            }
        }
        Value::Mapping(map) => {
            for (k, x) in map {
                let n = k.as_str().ok_or_else(|| bad("?"))?;
                let cond = match x {
                    Value::Null => "service_started",
                    Value::Mapping(c) => {
                        for (ck, _) in c {
                            let ck = ck.as_str().unwrap_or("?");
                            if ck != "condition" {
                                return Err(refuse_key(&format!("{at}{n}."), ck));
                            }
                        }
                        match c.get("condition").and_then(Value::as_str) {
                            None => "service_started",
                            Some(
                                c @ ("service_started"
                                | "service_healthy"
                                | "service_completed_successfully"),
                            ) => c,
                            Some(_) => return Err(bad(n)),
                        }
                    }
                    _ => return Err(bad(n)),
                };
                m.insert(n.to_owned(), cond);
            }
        }
        _ => return Err(bad("?")),
    }
    let mut out = Mapping::new();
    for (n, cond) in m {
        if n == me || !names.contains(&n) {
            return Err(bad(&n));
        }
        let mut c = Mapping::new();
        c.insert(s("condition"), s(cond));
        out.insert(Value::String(n), Value::Mapping(c));
    }
    Ok(Value::Mapping(out))
}

fn bind_ok(src: &str, base: &str) -> bool {
    parse_mount_path(src).is_ok()
        && (src == base || src.strip_prefix(base).is_some_and(|r| r.starts_with('/')))
}

fn valid_volume_name(x: &str) -> bool {
    (1..=64).contains(&x.len())
        && x.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && x.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_.-".contains(c))
}

/// One mount as `(type, source, target, read_only)`, from the short or the long syntax.
fn one_mount(it: &Value, at: &str) -> Result<(String, String, String, bool), Refusal> {
    let bad = || no("stack.refused.volume", format!("{at}volumes"));
    match it {
        Value::String(x) => {
            let (src, dst, ro) = match x.split(':').collect::<Vec<_>>().as_slice() {
                [a, b] => (*a, *b, false),
                [a, b, "ro"] => (*a, *b, true),
                [a, b, "rw"] => (*a, *b, false),
                _ => return Err(no("stack.refused.volume", format!("{at}{x}"))),
            };
            let kind = if src.starts_with(['/', '.', '~']) {
                "bind"
            } else {
                "volume"
            };
            Ok((kind.to_owned(), src.to_owned(), dst.to_owned(), ro))
        }
        Value::Mapping(m) => {
            for (k, _) in m {
                let key = k.as_str().unwrap_or("?");
                if !["type", "source", "target", "read_only"].contains(&key) {
                    return Err(refuse_key(&format!("{at}volumes."), key));
                }
            }
            let get = |k: &str| m.get(k).and_then(Value::as_str).map(str::to_owned);
            let kind = get("type").filter(|t| t == "bind" || t == "volume");
            let ro = match m.get("read_only") {
                None => false,
                Some(v) => v.as_bool().ok_or_else(bad)?,
            };
            Ok((
                kind.ok_or_else(bad)?,
                get("source").ok_or_else(bad)?,
                get("target").ok_or_else(bad)?,
                ro,
            ))
        }
        _ => Err(bad()),
    }
}

fn check_mounts(
    v: &Value,
    at: &str,
    base: &str,
    vols: &mut BTreeSet<String>,
) -> Result<Value, Refusal> {
    let items = v
        .as_sequence()
        .ok_or_else(|| no("stack.refused.volume", format!("{at}volumes")))?;
    let mut targets = BTreeSet::new();
    let mut out = Vec::new();
    for it in items {
        let (kind, src, dst, ro) = one_mount(it, at)?;
        // The source first: a socket mounted at its usual path should be named as such.
        if kind == "bind" {
            if src.contains("docker.sock") {
                return Err(no("stack.refused.docker_socket", format!("{at}{src}")));
            }
            if !bind_ok(&src, base) {
                return Err(no("stack.refused.bind", format!("{src} ({base})")));
            }
        } else {
            if !valid_volume_name(&src) {
                return Err(no("stack.refused.volume", format!("{at}{src}")));
            }
            vols.insert(src.clone());
        }
        if parse_mount_path(&dst).is_err() || !targets.insert(dst.clone()) {
            return Err(no("stack.refused.path", format!("{at}{dst}")));
        }
        let mut m = Mapping::new();
        m.insert(s("type"), s(&kind));
        m.insert(s("source"), Value::String(src));
        m.insert(s("target"), Value::String(dst));
        if ro {
            m.insert(s("read_only"), Value::Bool(true));
        }
        out.push(Value::Mapping(m));
    }
    Ok(Value::Sequence(out))
}

fn check_restart(v: &Value, at: &str) -> Result<Value, Refusal> {
    let x = match v {
        Value::Bool(false) => "no".to_owned(),
        other => text(other).unwrap_or_default(),
    };
    let ok = matches!(
        x.as_str(),
        "no" | "always" | "unless-stopped" | "on-failure"
    ) || x
        .strip_prefix("on-failure:")
        .is_some_and(|n| !n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit()));
    if ok {
        Ok(Value::String(x))
    } else {
        Err(no("stack.refused.value", format!("{at}restart")))
    }
}

fn check_service(
    base: &str,
    name: &str,
    def: &Mapping,
    names: &BTreeSet<String>,
    vols: &mut BTreeSet<String>,
) -> Result<Mapping, Refusal> {
    let at = format!("services.{name}.");
    for (k, _) in def {
        let key = k.as_str().unwrap_or("?");
        if !SERVICE_ALLOWED.contains(&key) {
            return Err(refuse_key(&at, key));
        }
    }
    let mut out = Mapping::new();
    let image = def
        .get("image")
        .and_then(Value::as_str)
        .filter(|x| valid_image(x))
        .ok_or_else(|| no("stack.refused.image", format!("{at}image")))?;
    out.insert(s("image"), s(image));
    for key in ["entrypoint", "command"] {
        if let Some(v) = def.get(key) {
            out.insert(s(key), words(v, &format!("{at}{key}"))?);
        }
    }
    if let Some(v) = def.get("working_dir") {
        let p = v.as_str().and_then(|p| parse_mount_path(p).ok());
        out.insert(
            s("working_dir"),
            Value::String(p.ok_or_else(|| no("stack.refused.path", format!("{at}working_dir")))?),
        );
    }
    if let Some(v) = def.get("user") {
        let u = text(v).filter(|u| {
            (1..=65).contains(&u.len())
                && u.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_.:-".contains(c))
        });
        out.insert(
            s("user"),
            Value::String(u.ok_or_else(|| no("stack.refused.value", format!("{at}user")))?),
        );
    }
    if let Some(v) = def.get("restart") {
        out.insert(s("restart"), check_restart(v, &at)?);
    }
    if let Some(v) = def.get("read_only") {
        let b = v
            .as_bool()
            .ok_or_else(|| no("stack.refused.value", format!("{at}read_only")))?;
        out.insert(s("read_only"), Value::Bool(b));
    }
    if let Some(v) = def.get("expose") {
        let bad = || no("stack.refused.value", format!("{at}expose"));
        let mut ports = Vec::new();
        for p in v.as_sequence().ok_or_else(bad)? {
            let n: u16 = text(p)
                .and_then(|p| p.parse().ok())
                .filter(|n| *n > 0)
                .ok_or_else(bad)?;
            ports.push(Value::String(n.to_string()));
        }
        out.insert(s("expose"), Value::Sequence(ports));
    }
    if let Some(v) = def.get("environment") {
        out.insert(s("environment"), check_env(v, &at)?);
    }
    if let Some(v) = def.get("healthcheck") {
        out.insert(
            s("healthcheck"),
            check_health(v, &format!("{at}healthcheck."))?,
        );
    }
    if let Some(v) = def.get("depends_on") {
        out.insert(s("depends_on"), check_depends(v, &at, name, names)?);
    }
    if let Some(v) = def.get("volumes") {
        out.insert(s("volumes"), check_mounts(v, &at, base, vols)?);
    }
    Ok(out)
}

/// Checks `text` for the app `app` and writes the file the panel will use.
pub fn check(text: &str, app: &str) -> Result<Checked, Refusal> {
    let top = parse(text)?;
    for (k, _) in &top {
        let key = k.as_str().unwrap_or("?");
        if !TOP_ALLOWED.contains(&key) && !key.starts_with("x-") {
            return Err(refuse_key("", key));
        }
    }
    let services = top
        .get("services")
        .and_then(Value::as_mapping)
        .filter(|m| (1..=MAX_SERVICES).contains(&m.len()))
        .ok_or_else(|| no("stack.refused.services", format!("1 to {MAX_SERVICES}")))?;
    let mut defs: BTreeMap<String, &Mapping> = BTreeMap::new();
    for (k, v) in services {
        let name = k.as_str().filter(|n| valid_service(n));
        let name = name.ok_or_else(|| no("stack.refused.service_name", format!("{k:?}")))?;
        let def = v
            .as_mapping()
            .ok_or_else(|| no("stack.refused.shape", format!("services.{name}")))?;
        defs.insert(name.to_owned(), def);
    }
    let names: BTreeSet<String> = defs.keys().cloned().collect();
    let base = bind_base(app);
    let mut vols = BTreeSet::new();
    let mut out_services = Mapping::new();
    for (name, def) in &defs {
        let c = check_service(&base, name, def, &names, &mut vols)?;
        out_services.insert(Value::String(name.clone()), Value::Mapping(c));
    }
    if let Some(declared) = top.get("volumes") {
        let m = match declared {
            Value::Null => None,
            Value::Mapping(m) => Some(m),
            _ => return Err(no("stack.refused.shape", "volumes")),
        };
        for (k, x) in m.into_iter().flatten() {
            let n = k.as_str().filter(|n| valid_volume_name(n));
            let n = n.ok_or_else(|| no("stack.refused.volume", format!("volumes.{k:?}")))?;
            // A driver, options or `external` would reach outside the stack's own volumes.
            if !matches!(x, Value::Null) && x.as_mapping().is_none_or(|m| !m.is_empty()) {
                return Err(no("stack.refused.key", format!("volumes.{n}")));
            }
            vols.insert(n.to_owned());
        }
    }
    let mut out = Mapping::new();
    out.insert(s("services"), Value::Mapping(out_services));
    if !vols.is_empty() {
        let mut v = Mapping::new();
        for n in &vols {
            v.insert(Value::String(n.clone()), Value::Mapping(Mapping::new()));
        }
        out.insert(s("volumes"), Value::Mapping(v));
    }
    let yaml = yaml_serde::to_string(&Value::Mapping(out))
        .map_err(|e| no("stack.refused.yaml", e.to_string()))?;
    Ok(Checked {
        yaml,
        services: names.into_iter().collect(),
    })
}

/// The file `docker compose` gets: the checked file plus what only the panel decides. Each
/// service gets its container name, and a routed service also joins the proxy's network
/// (`qalaa`); no other service is reachable from outside its own stack.
pub fn render(text: &str, app: &str, routed: &BTreeSet<String>) -> Result<String, Refusal> {
    let checked = check(text, app)?;
    let yaml_err = |e: yaml_serde::Error| no("stack.refused.yaml", e.to_string());
    let mut top: Mapping = yaml_serde::from_str(&checked.yaml).map_err(yaml_err)?;
    let mut any = false;
    if let Some(services) = top.get_mut("services").and_then(Value::as_mapping_mut) {
        for (k, v) in services.iter_mut() {
            let (Some(name), Some(svc)) = (k.as_str().map(str::to_owned), v.as_mapping_mut())
            else {
                continue;
            };
            svc.insert(
                s("container_name"),
                Value::String(container_name(app, &name)),
            );
            // Without it cleanup takes a stopped stack's containers for a stranger's.
            let mut labels = Mapping::new();
            labels.insert(s("qalaa.managed"), s("true"));
            svc.insert(s("labels"), Value::Mapping(labels));
            if routed.contains(&name) {
                any = true;
                let mut nets = Mapping::new();
                nets.insert(s("default"), Value::Mapping(Mapping::new()));
                nets.insert(s("qalaa"), Value::Mapping(Mapping::new()));
                svc.insert(s("networks"), Value::Mapping(nets));
            }
        }
    }
    if any {
        let mut ext = Mapping::new();
        ext.insert(s("external"), Value::Bool(true));
        let mut nets = Mapping::new();
        nets.insert(s("qalaa"), Value::Mapping(ext));
        top.insert(s("networks"), Value::Mapping(nets));
    }
    yaml_serde::to_string(&top).map_err(yaml_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse as parse_catalog};

    const GOOD: &str = "
services:
  web:
    image: nginx:1.27
    depends_on: [db]
    environment:
      - DB_PASSWORD
      - MODE=prod
    volumes:
      - data:/usr/share/nginx/html:ro
      - /srv/qalaa/stacks/blog/uploads:/uploads
    healthcheck:
      test: curl -f http://localhost/
      interval: 30s
  db:
    image: postgres@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    environment:
      POSTGRES_PASSWORD: ${DB_PASSWORD}
    restart: unless-stopped
volumes:
  data:
";

    fn refused(text: &str) -> Refusal {
        check(text, "blog").unwrap_err()
    }

    fn one(extra: &str) -> String {
        format!("services:\n  web:\n    image: nginx\n{extra}")
    }

    #[test]
    fn a_normal_file_is_accepted_and_rewritten_in_the_long_canonical_form() {
        let c = check(GOOD, "blog").unwrap();
        assert_eq!(c.services, ["db", "web"]);
        assert!(c.yaml.contains("type: volume") && c.yaml.contains("type: bind"));
        assert!(c.yaml.contains("DB_PASSWORD:") && c.yaml.contains("${DB_PASSWORD}"));
        assert!(c.yaml.contains("condition: service_started"));
        assert!(c.yaml.contains("- CMD-SHELL"));
        assert_eq!(required_vars(&c.yaml), ["DB_PASSWORD"]);
    }

    #[test]
    fn checking_is_idempotent_so_the_stored_file_passes_again() {
        let once = check(GOOD, "blog").unwrap();
        let twice = check(&once.yaml, "blog").unwrap();
        assert_eq!(once.yaml, twice.yaml);
    }

    #[test]
    fn the_same_input_gives_the_same_file_whatever_the_key_order() {
        let a = "services:\n  b: {image: x}\n  a: {image: y, restart: always}\n";
        let b = "services:\n  a: {restart: always, image: y}\n  b: {image: x}\n";
        assert_eq!(check(a, "t").unwrap().yaml, check(b, "t").unwrap().yaml);
    }

    #[test]
    fn host_access_keys_are_refused_with_their_own_message() {
        for key in [
            "privileged: true",
            "privileged: false",
            "cap_add: [NET_ADMIN]",
            "devices: ['/dev/sda:/dev/sda']",
            "security_opt: ['seccomp=unconfined']",
            "userns_mode: host",
            "pid: host",
            "ipc: host",
        ] {
            let r = refused(&one(&format!("    {key}\n")));
            assert_eq!(r.key, "stack.refused.host_access", "{key}");
            assert!(r.detail.starts_with("services.web."), "{}", r.detail);
        }
    }

    #[test]
    fn network_modes_and_published_ports_are_refused() {
        for key in [
            "network_mode: host",
            "network_mode: 'container:db'",
            "networks: [x]",
        ] {
            assert_eq!(
                refused(&one(&format!("    {key}\n"))).key,
                "stack.refused.network"
            );
        }
        let r = refused(&one("    ports: ['80:80']\n"));
        assert_eq!(
            (r.key, r.detail.as_str()),
            ("stack.refused.ports", "services.web.ports")
        );
        assert_eq!(
            refused("services: {a: {image: x}}\nnetworks: {n: {}}\n").key,
            "stack.refused.network"
        );
    }

    #[test]
    fn other_keys_are_refused_because_they_are_not_on_the_allow_list() {
        for (key, want) in [
            ("build: .", "stack.refused.build"),
            ("env_file: .env", "stack.refused.env_file"),
            ("container_name: x", "stack.refused.key"),
            ("sysctls: {a: b}", "stack.refused.key"),
            ("volumes_from: [db]", "stack.refused.key"),
            ("extra_hosts: ['a:1.2.3.4']", "stack.refused.key"),
            ("labels: {a: b}", "stack.refused.key"),
            ("something_new: 1", "stack.refused.key"),
        ] {
            assert_eq!(refused(&one(&format!("    {key}\n"))).key, want, "{key}");
        }
        assert_eq!(
            refused("services: {a: {image: x}}\nsecrets: {}\n").key,
            "stack.refused.key"
        );
        assert_eq!(
            refused("services: {a: {image: x}}\nname: p\n").key,
            "stack.refused.key"
        );
    }

    #[test]
    fn bind_mounts_must_be_inside_the_stack_directory() {
        let ok = one("    volumes:\n      - /srv/qalaa/stacks/blog/db:/var/lib/db\n");
        assert!(check(&ok, "blog").is_ok());
        for src in [
            "/etc",
            "/",
            "/srv/qalaa/stacks/other/db",
            "/srv/qalaa/stacks/blog/../other",
            "/srv/qalaa/stacks/blog2",
            "/srv/qalaa/stacks",
            "./data",
            "../data",
            "~/data",
            "/home/user",
        ] {
            let r = refused(&one(&format!("    volumes:\n      - {src}:/data\n")));
            assert_eq!(r.key, "stack.refused.bind", "{src}");
        }
        // The long syntax is held to the same rule.
        let long = one("    volumes:\n      - {type: bind, source: /etc, target: /data}\n");
        assert_eq!(refused(&long).key, "stack.refused.bind");
    }

    #[test]
    fn the_docker_socket_is_refused_by_name() {
        for src in [
            "/var/run/docker.sock",
            "/run/docker.sock",
            "/srv/qalaa/stacks/blog/docker.sock",
        ] {
            let r = refused(&one(&format!(
                "    volumes:\n      - {src}:/var/run/docker.sock\n"
            )));
            assert_eq!(r.key, "stack.refused.docker_socket", "{src}");
        }
    }

    #[test]
    fn container_paths_and_volume_names_are_checked() {
        for dst in ["/", "/proc", "/dev/x", "/var/run", "rel", "/a/../b", "/a b"] {
            let r = refused(&one(&format!("    volumes:\n      - data:{dst}\n")));
            assert_eq!(r.key, "stack.refused.path", "{dst}");
        }
        assert_eq!(
            refused(&one("    volumes:\n      - /data\n")).key,
            "stack.refused.volume"
        );
        assert_eq!(
            refused(&one("    volumes:\n      - Bad_Name:/data\n")).key,
            "stack.refused.volume"
        );
        assert_eq!(
            refused(&one("    volumes:\n      - a:/d:z\n")).key,
            "stack.refused.volume"
        );
        let driver = "services: {a: {image: x}}\nvolumes:\n  v:\n    driver: local\n    driver_opts: {device: /etc}\n";
        assert_eq!(refused(driver).key, "stack.refused.key");
        let ext = "services: {a: {image: x}}\nvolumes:\n  v: {external: true}\n";
        assert_eq!(refused(ext).key, "stack.refused.key");
    }

    #[test]
    fn variables_are_allowed_only_in_environment_values() {
        let ok = one("    environment:\n      A: ${A}\n      B: x$$y\n      C: ${C:-d}\n");
        assert!(check(&ok, "t").is_ok());
        for place in [
            "    command: echo $HOME\n",
            "    entrypoint: [sh, -c, 'echo $X']\n",
            "    healthcheck: {test: 'curl $URL'}\n",
        ] {
            assert_eq!(refused(&one(place)).key, "stack.refused.dollar", "{place}");
        }
        assert_eq!(
            check("services: {a: {image: 'x:${TAG}'}}", "t")
                .unwrap_err()
                .key,
            "stack.refused.image"
        );
        assert_eq!(
            refused(&one("    environment:\n      A: 'cost $5'\n")).key,
            "stack.refused.dollar"
        );
    }

    #[test]
    fn required_variables_skip_defaults_and_escaped_dollars() {
        let y = "a: ${ONE} $TWO ${THREE:-x} $$FOUR ${FIVE?e} ${ONE}";
        assert_eq!(required_vars(y), ["ONE", "TWO"]);
    }

    #[test]
    fn alias_bombs_and_deep_nesting_are_refused_by_the_parser() {
        // Each level repeats the one before nine times: far past the parser's limit on
        // repeated aliases while the text itself stays tiny.
        let mut bomb = String::from("a: &a [x,x,x,x,x,x,x,x,x]\n");
        for i in 1..12 {
            let prev = (b'a' + i - 1) as char;
            let cur = (b'a' + i) as char;
            bomb.push_str(&format!("{cur}: &{cur} [*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev}]\n"));
        }
        assert!(bomb.len() < MAX_BYTES);
        assert_eq!(refused(&bomb).key, "stack.refused.yaml");
        let deep = format!("{}{}", "[".repeat(1000), "]".repeat(1000));
        assert_eq!(refused(&deep).key, "stack.refused.yaml");
    }

    #[test]
    fn shape_size_and_names_are_checked() {
        assert_eq!(refused("- a").key, "stack.refused.shape");
        assert_eq!(refused("services: [").key, "stack.refused.yaml");
        assert_eq!(refused("services: {}").key, "stack.refused.services");
        assert_eq!(refused("version: '3'").key, "stack.refused.services");
        assert_eq!(
            refused(&"a".repeat(MAX_BYTES + 1)).key,
            "stack.refused.too_big"
        );
        assert_eq!(
            refused("services: {Web: {image: x}}").key,
            "stack.refused.service_name"
        );
        assert_eq!(
            refused("services: {web_1: {image: x}}").key,
            "stack.refused.service_name"
        );
        assert_eq!(refused("services: {web: {}}").key, "stack.refused.image");
        assert_eq!(
            refused("services: {web: {image: 'x; id'}}").key,
            "stack.refused.image"
        );
        assert_eq!(
            refused("services: {web: {image: x, depends_on: [nope]}}").key,
            "stack.refused.depends"
        );
        assert_eq!(
            refused("services: {web: {image: x, depends_on: [web]}}").key,
            "stack.refused.depends"
        );
        let many: String = (0..=MAX_SERVICES)
            .map(|i| format!("  s{i}: {{image: x}}\n"))
            .collect();
        assert_eq!(
            refused(&format!("services:\n{many}")).key,
            "stack.refused.services"
        );
    }

    #[test]
    fn yaml_anchors_and_merge_keys_are_resolved_before_checking() {
        let ok = "x-base: &b {image: nginx, restart: always}\nservices:\n  web:\n    <<: *b\n";
        assert!(check(ok, "t").unwrap().yaml.contains("restart: always"));
        // A forbidden key that arrives through a merge is refused all the same.
        let bad = "x-base: &b {image: nginx, privileged: true}\nservices:\n  web:\n    <<: *b\n";
        assert_eq!(
            check(bad, "t").unwrap_err().key,
            "stack.refused.host_access"
        );
    }

    #[test]
    fn a_repeated_key_is_refused_so_it_cannot_override_a_checked_value() {
        for text in [
            "services:\n  web:\n    image: nginx\n    image: other\n",
            "services:\n  web: {image: nginx}\n  web: {image: other}\n",
            "services: {web: {image: nginx}}\nservices: {web: {image: other}}\n",
        ] {
            assert_eq!(refused(text).key, "stack.refused.yaml", "{text}");
        }
    }

    #[test]
    fn very_deep_nesting_is_refused_without_overflowing_the_stack() {
        // Both styles, as deep as the size limit allows.
        let flow = format!("services: {}", "[".repeat(MAX_BYTES - 16));
        let block = format!("services:\n  {}a\n", "- ".repeat(20_000));
        for text in [flow, block] {
            assert_eq!(refused(&text).key, "stack.refused.yaml");
        }
    }

    #[test]
    fn render_names_containers_and_joins_only_routed_services_to_the_proxy_network() {
        let routed = BTreeSet::from(["web".to_owned()]);
        let y = render(GOOD, "blog", &routed).unwrap();
        assert!(y.contains("container_name: qalaa-stack-blog-web"));
        assert!(y.contains("container_name: qalaa-stack-blog-db"));
        assert_eq!(y.matches("qalaa.managed: 'true'").count(), 2);
        assert_eq!(y.matches("external: true").count(), 1);
        let v: Mapping = yaml_serde::from_str(&y).unwrap();
        let svc = |n: &str| v.get("services").unwrap().get(n).unwrap().clone();
        assert!(svc("web").get("networks").is_some());
        assert!(svc("db").get("networks").is_none());
        let none = render(GOOD, "blog", &BTreeSet::new()).unwrap();
        assert!(!none.contains("qalaa:") && !none.contains("external"));
    }

    #[test]
    fn render_refuses_a_stored_file_that_no_longer_passes() {
        let routed = BTreeSet::new();
        assert!(render(&one("    privileged: true\n"), "t", &routed).is_err());
    }

    #[test]
    fn every_error_key_exists_in_both_catalogs() {
        let ar = parse_catalog(AR_JSON).unwrap();
        let en = parse_catalog(EN_JSON).unwrap();
        for k in ERROR_KEYS {
            assert!(ar.contains_key(*k) && en.contains_key(*k), "{k}");
        }
    }
}
