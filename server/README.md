# Sync server

Stores one encrypted vault per account, and documents shared between accounts. It cannot read hosts, keys or passwords;
devices merge changes themselves and the server refuses uploads based on a stale copy.

## Deploy

Needs Docker on the build machine, and Debian with passwordless sudo and Tailscale on the host.

```sh
./server/build-linux.sh
./server/deploy.sh user@host
```

It listens on the host's Tailscale address, port 8787.

## Docker, behind a reverse proxy

On the host, with the repository checked out:

```sh
cp server/docker/.env.example server/docker/.env   # then fill it in
docker compose -f server/docker/compose.yml up -d --build
```

Route your HTTPS hostname to `http://tosh-server:8787`. For a Traefik that uses the file
provider, `server/docker/add-route.sh <dynamic.yml> <hostname>` does that.

## Accounts

People can sign in with accounts from your OIDC provider: see [AUTHENTIK.md](AUTHENTIK.md).
Or, without a provider, give out tokens. Run on the host:

```sh
sudo -u tosh tosh-server add-user <name>      # prints the token once
sudo -u tosh tosh-server remove-user <name>   # ends access, keeps the data
sudo -u tosh tosh-server activity <name>      # connection log, if the device sends it
sudo -u tosh tosh-server accounts             # signed-in accounts and their folders
```

Then in Tosh open **Sync**, or on a new device sign in on the first screen: Tosh asks for your master password if the account has a vault, and creates one if not.

## Sharing

Accounts signed in through OIDC can share encrypted documents (`/v1/me`, `/v1/people`,
`/v1/shares`); token accounts get 403. Devices encrypt each document and seal its key for
every member, so the server only holds ciphertext.

- **The identity provider must control emails.** People are found by the `email` claim, and
  `email_verified` is not checked. Do not let users set or change their own email, or they
  can receive shares meant for someone else.
- Public keys are handed out by this server, so sharing trusts it not to swap them.
- Removing a member stops their access here, but not their copy of the key or of what they
  already downloaded.
- `/v1/people?email=` puts an email address in the URL: check what your proxy logs.
- Shares live in `shares/<id>/` with their last 20 versions. Deleted ones are moved to
  `deleted-shares/`; remove them by hand if you must.

## What is stored

In `/var/lib/tosh-server`: hashes of the tokens and, per account, the encrypted vault,
its last 20 versions (`history/`) and the connection log.

- Anyone who copies the vault file can try passwords against it offline, so use a long master password.
- The connection log is **not** encrypted. It is off unless a device turns it on.
- Plain HTTP is accepted only for Tailscale and local addresses. Anywhere else, put HTTPS in front.
- Back up the data directory yourself; nothing does it for you.
