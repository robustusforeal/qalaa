# Qalaa release image: the panel (qalaa-web) and the proxy (qalaa-proxy) in one image.
# Build from the repository root:
#   docker build -t qalaa .
# The default command is the panel. To run the proxy from the same image:
#   docker run --entrypoint /usr/local/bin/qalaa-proxy ghcr.io/robustusforeal/qalaa
# No secret is baked in. Pass QALAA_DATABASE_URL_FILE and QALAA_SECRET_KEY_FILE (or the
# plain variables) at run time. See docs/configuration.md.

# Base images are pinned by digest (the multi-arch index) and Dependabot moves the pins.
FROM rust:1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
# OpenSSL is needed by the proxy (Pingora). The panel uses rustls.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl-dev pkg-config cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
# Compiled into the panel as its favicon.
COPY docs/assets/logo.svg ./docs/assets/logo.svg
RUN cargo build --release --locked -p qalaa-web -p qalaa-proxy \
    && mkdir -p -m 700 /out/state/ssh

# distroless cc: glibc, libgcc, libssl3 and CA certificates, no shell and no package manager.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
LABEL org.opencontainers.image.source="https://github.com/robustusforeal/qalaa" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.title="Qalaa"
COPY --from=build /src/target/release/qalaa-web /usr/local/bin/qalaa-web
COPY --from=build /src/target/release/qalaa-proxy /usr/local/bin/qalaa-proxy
# Where the panel keeps its SSH key, owned by the image user so that a fresh named volume is
# writable without a chown.
COPY --from=build --chown=65532:65532 /out/state /var/lib/qalaa
VOLUME /var/lib/qalaa
# The panel listens on loopback by default. In a container it must listen on all
# interfaces, and the published port should still sit behind a TLS proxy.
ENV QALAA_BIND=0.0.0.0:3000
EXPOSE 3000
# The image has no shell and no curl, so the panel checks itself: the flag asks GET /healthz on
# QALAA_BIND. When this image runs the proxy instead, turn the check off (--no-healthcheck).
HEALTHCHECK --interval=30s --timeout=8s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/qalaa-web", "--healthcheck"]
# Non-root user of the distroless image (uid 65532).
USER nonroot
ENTRYPOINT ["/usr/local/bin/qalaa-web"]
