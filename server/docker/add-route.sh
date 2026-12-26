#!/bin/sh
# Adds Tosh to a Traefik that uses the file provider, keeping a backup.
# /v1 goes to the sync server; everything else on the hostname to the website.
# Usage: add-route.sh <traefik dynamic.yml> <hostname>
# Expects "websecure" and "web" entrypoints, a "letsencrypt" resolver and a
# "redirect-to-https" middleware.
set -eu
file=$1
domain=$2
[ -f "$file" ] || { echo "not found: $file" >&2; exit 1; }
printf '%s' "$domain" | grep -Eq '^([a-z0-9-]+\.)+[a-z]{2,}$' || { echo "not a hostname: $domain" >&2; exit 1; }
if grep -q '^    tosh-secure:' "$file"; then
  echo "route already present in $file" >&2
  exit 1
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
awk -v d="$domain" '
  { print }
  /^  routers:[[:space:]]*$/ {
    print "    tosh:"
    print "      rule: \"Host(`" d "`)\""
    print "      entryPoints: [web]"
    print "      middlewares: [redirect-to-https]"
    print "      service: tosh"
    print "    tosh-secure:"
    print "      rule: \"Host(`" d "`) && PathPrefix(`/v1`)\""
    print "      entryPoints: [websecure]"
    print "      tls: { certResolver: letsencrypt }"
    print "      service: tosh"
    print "    tosh-site:"
    print "      rule: \"Host(`" d "`)\""
    print "      entryPoints: [websecure]"
    print "      tls: { certResolver: letsencrypt }"
    print "      service: tosh-site"
    routers = 1
  }
  /^  services:[[:space:]]*$/ {
    print "    tosh: { loadBalancer: { servers: [{ url: \"http://tosh-server:8787\" }] } }"
    print "    tosh-site: { loadBalancer: { servers: [{ url: \"http://tosh-site:8080\" }] } }"
    services = 1
  }
  END { exit !(routers && services) }
' "$file" > "$tmp" || { echo "unexpected layout in $file; nothing changed" >&2; exit 1; }

backup="$file.bak-tosh-$(date +%Y%m%d%H%M%S)"
cp -p "$file" "$backup"
cat "$tmp" > "$file" # keeps owner and mode; Traefik reloads on change
echo "route added for https://$domain (backup: $backup)"
