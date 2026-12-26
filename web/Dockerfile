# The download website. The build context is the repository root.
FROM rust:1-alpine AS build
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY apps apps
COPY server server
COPY web/server web/server
RUN cargo build --release --locked --jobs 2 -p tosh-site

FROM alpine:3.22
RUN adduser -D -H -u 10001 tosh
COPY --from=build /src/target/release/tosh-site /usr/local/bin/tosh-site
COPY web/site /srv/site
USER tosh
ENV TOSH_SITE_LISTEN=0.0.0.0:8080 TOSH_SITE_DIR=/srv/site TOSH_RELEASE_DIR=/srv/releases
ENTRYPOINT ["tosh-site"]
