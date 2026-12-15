FROM docker.io/library/rust:1.100-alpine3.25 AS tools
RUN rustup component add rustfmt clippy
# Prüft die Abhängigkeiten gegen die RustSec-Datenbank bekannter Sicherheitslücken
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install cargo-audit --locked

FROM tools AS source
WORKDIR /src
ENV CARGO_TARGET_DIR=/target
COPY Cargo.toml Cargo.lock ./
COPY templates ./templates
COPY static ./static
COPY src ./src

# Format, Lints, Tests und Sicherheitslücken. build.sh baut diese Stage vor dem eigentlichen Image.
FROM source AS check
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/target \
    touch src/main.rs \
    && cargo fmt --check \
    && cargo clippy --locked --all-targets -- -D warnings \
    && cargo test --locked \
    && cargo audit

# Alpine linkt gegen musl, das Binary ist daher statisch und läuft ohne Basis-Image.
# "touch" verhindert, dass cargo bei älteren Zeitstempeln ein altes Binary aus dem Cache nimmt.
FROM source AS build
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/target \
    touch src/main.rs \
    && cargo build --release --locked \
    && cp /target/release/auth /auth

FROM scratch AS runtime
COPY --from=build /auth /auth
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/auth"]
CMD ["run"]
