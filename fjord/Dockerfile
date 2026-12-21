FROM rust:1.100-alpine AS builder
WORKDIR /app
RUN apk add --no-cache musl-dev gcc
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main(){}' >src/main.rs && cargo build --locked --release && rm -r src
COPY src src
COPY web web
RUN touch src/main.rs && cargo test --locked --release && cargo build --locked --release
FROM scratch
COPY --from=builder /app/target/release/traffic /traffic
USER 1000:1000
ENTRYPOINT ["/traffic"]
