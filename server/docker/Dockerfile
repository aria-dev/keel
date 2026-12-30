# Builds the server from source. The build context is the repository root.
FROM rust:1-alpine AS build
# ring, used to fetch the sign-in provider keys, compiles some C.
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY apps apps
COPY server server
# Leave some of the machine for whatever else it is running.
RUN cargo build --release --locked --jobs 2 -p keel-server

FROM alpine:3.22
RUN adduser -D -H -u 10001 keel && install -d -o keel -g keel -m 700 /var/lib/keel-server
COPY --from=build /src/target/release/keel-server /usr/local/bin/keel-server
USER keel
# No published port: only the reverse proxy on the shared network reaches it.
ENTRYPOINT ["keel-server"]
CMD ["serve", "0.0.0.0:8787"]
