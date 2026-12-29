FROM rust:1.100-slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build -p guardkit-proxy --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 guardkit \
    && useradd --system --uid 10001 --gid guardkit --no-create-home --shell /usr/sbin/nologin guardkit \
    && mkdir -p /var/lib/guardkit /etc/guardkit \
    && chown -R guardkit:guardkit /var/lib/guardkit /etc/guardkit

COPY --from=builder /app/target/release/guardkit /usr/local/bin/guardkit
COPY --chown=guardkit:guardkit --chmod=0640 lab/guard.json /etc/guardkit/guard.json

USER guardkit:guardkit
EXPOSE 8080 8443 9090
ENTRYPOINT ["/usr/local/bin/guardkit"]
