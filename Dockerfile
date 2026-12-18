# Build: docker build -t forgeprobe .
# Run:   docker run -p 127.0.0.1:8420:8420 -v forgeprobe-data:/data forgeprobe
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked || cargo build --release
FROM debian:bookworm-slim
RUN useradd -r -d /data forgeprobe && mkdir -p /data && chown forgeprobe /data
COPY --from=build /src/target/release/forgeprobe /usr/local/bin/
USER forgeprobe
VOLUME /data
EXPOSE 8420
ENTRYPOINT ["forgeprobe","serve","--bind","0.0.0.0","--data-dir","/data"]
