# Qalaa proxy image (ghcr.io/robustusforeal/qalaa-proxy). Build from the repository root:
#   docker build -f crates/qalaa-proxy/Dockerfile -t qalaa-proxy .
# Run on a managed server. The panel writes routes.json into ~/.qalaa/proxy over SSH, so run
# the container as the user that owns that directory (it must be able to write certificates):
#   docker run -d --name qalaa-proxy --restart unless-stopped --network qalaa \
#     --user "$(id -u):$(id -g)" -p 80:80 -p 443:443 \
#     -v "$HOME/.qalaa/proxy:/var/lib/qalaa-proxy" \
#     -e QALAA_ACME_EMAIL=you@example.com -e QALAA_ACME_TOS_AGREED=1 \
#     ghcr.io/robustusforeal/qalaa-proxy:<version>
# Ports 80 and 443 for a non-root user: Docker lowers net.ipv4.ip_unprivileged_port_start to 0
# inside the container, so no capability and no root is needed. On a runtime that does not
# (host networking, some Podman set-ups), add --sysctl net.ipv4.ip_unprivileged_port_start=0.

# Base images are pinned by digest (the multi-arch index) and Dependabot moves the pins.
FROM rust:1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
# OpenSSL is needed by Pingora.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl-dev pkg-config cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --release --locked -p qalaa-proxy \
    && mkdir -p /out/state

# distroless cc: glibc, libgcc, libssl3 and CA certificates, no shell and no package manager.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
LABEL org.opencontainers.image.source="https://github.com/robustusforeal/qalaa" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.title="Qalaa proxy"
COPY --from=build /src/target/release/qalaa-proxy /usr/local/bin/qalaa-proxy
# Named volume default: a fresh volume is created owned by the image user (uid 65532).
COPY --from=build --chown=65532:65532 /out/state /var/lib/qalaa-proxy
VOLUME /var/lib/qalaa-proxy
EXPOSE 80 443
USER nonroot
ENTRYPOINT ["/usr/local/bin/qalaa-proxy"]
