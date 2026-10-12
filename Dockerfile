FROM rust:1.90-bookworm AS build
WORKDIR /build
COPY Cargo.toml ./
COPY migrations ./migrations
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* && groupadd -g 10001 chat && useradd -u 10001 -g chat -M -s /usr/sbin/nologin chat
WORKDIR /app
COPY --from=build /build/target/release/private-chat /usr/local/bin/private-chat
COPY web ./web
# The checkout may have restrictive modes (e.g. umask 077); the app user must be able to read static files.
RUN chmod -R a+rX /app/web
USER 10001:10001
EXPOSE 8443
ENTRYPOINT ["private-chat"]
CMD ["serve"]
