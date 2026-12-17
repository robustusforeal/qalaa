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
FROM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
# OpenSSL is needed by Pingora.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl-dev pkg-config cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p qalaa-proxy \
    && mkdir -p /out/state

# distroless base: glibc, libssl3 and CA certificates, no shell and no package manager.
FROM gcr.io/distroless/base-debian12:nonroot@sha256:7f0c72cd138b442ae0deeb69c08b1acf5525439ba251a49ad93c320a061567e5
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
