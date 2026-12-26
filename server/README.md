# Sync server

Stores one encrypted vault per account. It cannot read hosts, keys or passwords;
devices merge changes themselves and the server refuses uploads based on a stale copy.

## Deploy

Needs Docker on the build machine, and Debian with passwordless sudo and Tailscale on the host.

```sh
./server/build-linux.sh
./server/deploy.sh user@host
```

It listens on the host's Tailscale address, port 8787.

## Docker, behind a reverse proxy

```sh
./server/build-linux.sh
cp dist/tosh-server server/docker/
```

Copy `server/docker/` to the host, fill in `.env` from `.env.example`, run
`docker compose up -d --build`, and route your HTTPS hostname to `http://tosh-server:8787`.

## Accounts

People can sign in with accounts from your OIDC provider: see [AUTHENTIK.md](AUTHENTIK.md).
Or, without a provider, give out tokens. Run on the host:

```sh
sudo -u tosh tosh-server add-user <name>      # prints the token once
sudo -u tosh tosh-server remove-user <name>   # ends access, keeps the data
sudo -u tosh tosh-server activity <name>      # connection log, if the device sends it
sudo -u tosh tosh-server accounts             # signed-in accounts and their folders
```

Then in Tosh open **Sync**, or on a new device choose **I already use Tosh on another device**.

## What is stored

In `/var/lib/tosh-server`: hashes of the tokens and, per account, the encrypted vault,
its last 20 versions (`history/`) and the connection log.

- Anyone who copies the vault file can try passwords against it offline, so use a long master password.
- The connection log is **not** encrypted. It is off unless a device turns it on.
- Plain HTTP is accepted only for Tailscale and local addresses. Anywhere else, put HTTPS in front.
- Back up the data directory yourself; nothing does it for you.
