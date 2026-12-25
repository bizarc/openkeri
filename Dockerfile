# openkeri-serve, one image for every service it runs. Which one is the first argument:
#
#   docker run -v witness:/data -v ./witness.json:/data/config.json:ro IMAGE witness config.json
#
# openkeri-serve/README.md has how to run it, and openkeri-serve/deploy a compose file for it.
# tools/image/check.sh builds it and tries each service in it.

# The Rust version of tools/repeatable/rust-version, which tools/image/check.sh compares.
ARG RUST=1.100.1
FROM rust:${RUST}-bookworm AS build
WORKDIR /src
COPY . .
RUN CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --locked --release -p openkeri-serve \
    && mkdir -p /out/data \
    && cp target/release/openkeri-serve /out/

# A C library and certificate roots, and no shell. It runs as the user 65532.
FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/bizarc/openkeri" \
      org.opencontainers.image.title="openkeri-serve" \
      org.opencontainers.image.description="KERI services on openkeri: a witness, a watcher, a registrar, an observer and a ledger registrar" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY LICENSE /usr/share/doc/openkeri-serve/LICENSE
COPY --from=build /out/openkeri-serve /usr/local/bin/openkeri-serve
# Where the configuration, the key and the store are. A volume made here belongs to the user the
# service runs as.
COPY --from=build --chown=65532:65532 /out/data /data
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/openkeri-serve"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD ["/usr/local/bin/openkeri-serve", "health", "/data/config.json"]
