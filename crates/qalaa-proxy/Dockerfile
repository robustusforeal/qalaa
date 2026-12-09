# Qalaa proxy image. Build from the repository root:
#   docker build -f crates/qalaa-proxy/Dockerfile -t qalaa-proxy .
# Run on a managed server (the panel writes routes.json into the mounted directory):
#   docker run -d --name qalaa-proxy --restart unless-stopped --network qalaa \
#     -p 80:80 -p 443:443 -v "$HOME/.qalaa/proxy:/var/lib/qalaa-proxy" \
#     -e QALAA_ACME_EMAIL=you@example.com -e QALAA_ACME_TOS_AGREED=1 qalaa-proxy
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends libssl-dev pkg-config cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release -p qalaa-proxy

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/qalaa-proxy /usr/local/bin/qalaa-proxy
VOLUME /var/lib/qalaa-proxy
EXPOSE 80 443
ENTRYPOINT ["/usr/local/bin/qalaa-proxy"]