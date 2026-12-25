FROM rust:1.85-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build -p guardkit-proxy --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/guardkit /usr/local/bin/guardkit
COPY lab/guard.json /etc/guardkit/guard.json
EXPOSE 8080 8443 9090
ENTRYPOINT ["/usr/local/bin/guardkit"]
