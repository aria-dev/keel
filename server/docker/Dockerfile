# Packages the static binary from ../build-linux.sh; nothing is compiled here.
FROM alpine:3.22
RUN adduser -D -H -u 10001 tosh && install -d -o tosh -g tosh -m 700 /var/lib/tosh-server
COPY tosh-server /usr/local/bin/tosh-server
USER tosh
# No published port: only the reverse proxy on the shared network reaches it.
ENTRYPOINT ["tosh-server"]
CMD ["serve", "0.0.0.0:8787"]
