FROM rust:1.100-alpine AS builder
WORKDIR /app
RUN apk add --no-cache musl-dev gcc
COPY Cargo.toml Cargo.lock* ./
RUN mkdir src && echo 'fn main(){}' >src/main.rs && cargo build --release && rm -r src
COPY src src
RUN touch src/main.rs && cargo test --release && cargo build --release
FROM scratch
COPY --from=builder /app/target/release/fjord-guard /fjord-guard
COPY --from=builder /app/Cargo.lock /Cargo.lock
