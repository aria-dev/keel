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
every member, so the server only holds ciphertext. Only a share's owner can write to it; members
read. Shares carry no passwords or private keys.

- **The identity provider must control emails.** People are found by the `email` claim. Unless
  you require verification (below), `email_verified` is not checked: do not let users set or
  change their own email, or they can receive shares meant for someone else.
- Public keys are handed out by this server, so sharing trusts it not to swap them.
- Removing a member stops their access here, but not their copy of the key or of what they
  already downloaded.
- Shares live in `shares/<id>/` with their last 20 versions. Deleted ones are moved to
  `deleted-shares/`, keeping only the latest version.
- Each owner may use 256 MB for documents, old versions and deleted copies, and own 200 shares.
  When the space runs out, these are removed in turn, oldest first: old versions of the share
  being saved, deleted copies, then old versions of other shares. The previous version of each
  share is kept even over the limit, up to another 256 MB of such versions. An upload is refused
  (507) only if current documents alone do not fit and it would add to them, so an owner over the
  limit can still shrink a share.

### Requiring a verified email

`TOSH_OIDC_REQUIRE_VERIFIED_EMAIL=true` (default `false`) allows sharing only when the sign-in
token has `email_verified` true. Set it in `/etc/tosh-server.env` or `docker/.env` and restart.
Vault sync is not affected. Some providers send `false` or nothing unless configured, so check
yours first.

With it on:

- Other accounts get 422 from every sharing route, including shares they already belong to.
  The app skips sharing when syncing, and keeps its local copies.
- An unverified owner's changes to their shares are not uploaded, so members do not see them.
- Accounts published before this setting existed are not found, and cannot be added, until their
  app has synced once.
- Turning it on does not remove anyone from a share. If users could set unverified emails before,
  review each share's members.

## Limits

A vault or document request may be 8 MB and any other 16 KB. Four vault or document requests run at
once, at most two of them for one account; others wait. An upload takes one of the four only once
it has arrived, and is dropped (408) after 10 seconds of silence. Uploads still arriving may hold
16 MB between them and 8 MB for one account, not counting the first 128 KB of each; beyond that
they are refused (429). Once its headers have arrived, a request has 60 seconds to be answered,
and a large answer another 60 seconds to be received before the connection is dropped. A
connection which takes 100 seconds to send headers, or is idle that long, is closed. The number
of connections is not limited.

## Resetting an account

For someone who has lost both their master password and recovery key. `DELETE /v1/vault` with
`{"confirm":"erase"}` and their bearer token answers 204. For that account only:

- The vault is emptied, one revision on. Shares it owns are deleted, it leaves shares owned by
  others, and its published profile is removed.
- The old vault is moved to `users/<account>/reset-vaults/<revision>.json` (the newest 5 are kept).
  Deleted shares are in `deleted-shares/`.

Until a new vault is saved, `PUT /v1/vault` answers 410 and writes nothing unless the body has
`"fresh": true`, so that a device signed in from before the reset cannot put the old vault back.
Send `fresh` only when the user is setting up a new vault. Each reset that changed something is
logged with the account id.

Anyone holding the account's token can do this. To put the vault back, which only helps if the old
master password or recovery key turns up, stop the server and run as its user, with `N` the file
to restore. The revision must end up higher than the current one:

```sh
cd /var/lib/tosh-server/users/<account>
jq -c --argjson now "$(jq .revision vault.json)" '.revision = $now + 1' reset-vaults/N.json > restore.tmp
mv restore.tmp vault.json
```

A deleted share goes back with `mv deleted-shares/<id> shares/<id>`. Memberships in other people's
shares and pending invites are not restored; the owners have to add the account again.

## What is stored

In `/var/lib/tosh-server`: hashes of the tokens and, per account, the encrypted vault,
its last 20 versions (`history/`, up to 64 MB, so fewer of a large vault) and the connection log.

- Anyone who copies the vault file can try passwords against it offline, so use a long master password.
- The connection log is **not** encrypted. It is off unless a device turns it on.
- Plain HTTP is accepted only for Tailscale and local addresses. Anywhere else, put HTTPS in front.
- Back up the data directory yourself; nothing does it for you.
