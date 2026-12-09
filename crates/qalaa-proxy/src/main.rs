#[cfg(unix)]
fn main() {
    let addr = std::env::var("QALAA_PROXY_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    if let Err(e) = qalaa_proxy::run(&addr) {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("qalaa-proxy runs on Unix only");
    std::process::exit(2);
}
