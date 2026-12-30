# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM rust:1.101.0-slim AS build
ARG TARGETARCH
# rust-lld links static musl binaries for both architectures: no C compiler needed.
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN case "$TARGETARCH" in \
      arm64) target=aarch64-unknown-linux-musl ;; \
      amd64) target=x86_64-unknown-linux-musl ;; \
      *) echo "unsupported architecture: $TARGETARCH"; exit 1 ;; \
    esac \
 && rustup target add "$target" \
 && cargo build --release --locked --target "$target" \
 && cp "target/$target/release/honeypot" /honeypot

FROM scratch AS image-arm64
LABEL io.hass.arch="aarch64"
FROM scratch AS image-amd64
LABEL io.hass.arch="amd64"

FROM image-${TARGETARCH}
ARG BUILD_VERSION=dev
LABEL io.hass.type="app" \
      io.hass.version="$BUILD_VERSION" \
      org.opencontainers.image.title="Home Assistant Honeypot" \
      org.opencontainers.image.source="https://github.com/Code-and-Sorcery/home-assistant-honeypot" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /honeypot /honeypot
ENTRYPOINT ["/honeypot"]
