FROM rust:1.99-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && \
    cargo build --release && \
    rm -rf src

COPY src ./src
RUN touch src/main.rs && \
    cargo build --release

FROM debian:trixie-slim

COPY --from=builder /build/target/release/redoxide /redoxide
COPY config.example.toml /config.example.toml

EXPOSE 25565

# A real status ping: a hung proxy still accepts TCP connections.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/redoxide", "healthcheck"]

ENTRYPOINT ["/redoxide"]
