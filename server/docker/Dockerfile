# Builds the server from source. The build context is the repository root.
FROM rust:1-alpine AS build
# ring, used to fetch the sign-in provider keys, compiles some C.
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY apps apps
COPY server server
COPY web/server web/server
# Leave some of the machine for whatever else it is running.
RUN cargo build --release --locked --jobs 2 -p tosh-server

FROM alpine:3.22
RUN adduser -D -H -u 10001 tosh && install -d -o tosh -g tosh -m 700 /var/lib/tosh-server
COPY --from=build /src/target/release/tosh-server /usr/local/bin/tosh-server
USER tosh
# No published port: only the reverse proxy on the shared network reaches it.
ENTRYPOINT ["tosh-server"]
CMD ["serve", "0.0.0.0:8787"]
