FROM rust:1.95-slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/pqradar /usr/local/bin/pqradar
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["pqradar", "serve", "--host", "0.0.0.0"]
