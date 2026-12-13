FROM python:3.13-slim AS assets
WORKDIR /app
RUN pip install --no-cache-dir brotli==1.1.0
COPY tools/assets.py tools/
COPY dist dist
RUN python tools/assets.py /assets

FROM rust:1.100-alpine AS builder
WORKDIR /app
RUN apk add --no-cache musl-dev
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && touch src/main.rs && cargo fetch --locked
COPY --from=assets /assets /assets
ENV SITE_ASSETS=/assets
COPY build.rs .
COPY src src
RUN cargo test --locked --release && cargo build --locked --release

FROM scratch
COPY --from=builder /app/target/release/tsrv /tsrv
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/tsrv"]
