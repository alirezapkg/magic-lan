FROM rust:1.85-slim AS builder
WORKDIR /app
COPY . .
RUN cargo build --manifest-path server/Cargo.toml --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/server/target/release/rustlan-server /usr/local/bin/rustlan-server
COPY server/rustlan.example.toml /opt/rustlan/rustlan.toml
WORKDIR /opt/rustlan
EXPOSE 42000/udp 42001/tcp 443/tcp
CMD ["rustlan-server"]
