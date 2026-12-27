# Multi-stage hardened build for G4 Passive OT Security Monitor (F5)
# Produces a minimal non-root container requiring ONLY CAP_NET_RAW on the capture interface.

FROM rust:1.96-alpine AS builder
RUN apk add --no-cache musl-dev libpcap-dev pkgconfig
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p ot-monitor --locked

FROM alpine:3.21
RUN apk add --no-cache libpcap ca-certificates \
    && adduser -D -H -u 10001 ot-monitor
COPY --from=builder /src/target/release/ot-monitor /usr/local/bin/ot-monitor
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/ot-monitor"]
# Run with:
#   docker run --rm --read-only --cap-drop=ALL --cap-add=NET_RAW \
#     --network=host ot-monitor --interface eth1 --sensor sensor-01 --zone cell-a
