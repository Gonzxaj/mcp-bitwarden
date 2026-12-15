FROM --platform=$BUILDPLATFORM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS builder
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv cmake \
    && python3 -m venv /opt/tools \
    && /opt/tools/bin/pip install --no-cache-dir cargo-zigbuild==0.25.0 ziglang==0.14.1 \
    && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
ENV PATH="/opt/tools/bin:${PATH}"
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src src
ARG TARGETARCH
RUN case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac \
    && target="$arch-unknown-linux-musl" \
    && cargo zigbuild --locked --release --target "$target" --bin vaultmcp \
    && cp "target/$target/release/vaultmcp" /vaultmcp \
    && readelf -l /vaultmcp > /headers && ! grep -q INTERP /headers

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG SOURCE=file:///build
LABEL org.opencontainers.image.title="VaultMCP" \
      org.opencontainers.image.source="$SOURCE" \
      org.opencontainers.image.licenses="GPL-3.0-only"
COPY --from=builder /vaultmcp /usr/local/bin/vaultmcp
ENV PATH="/usr/local/bin:/usr/bin:/bin"
USER 65532:65532
ENTRYPOINT ["vaultmcp"]
CMD ["serve"]
HEALTHCHECK --interval=10s --start-period=5s --start-interval=1s CMD ["vaultmcp","healthcheck"]
