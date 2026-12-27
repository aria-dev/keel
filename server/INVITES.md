# Invite codes: server contract

Replaces `/v1/replies` (never deployed), which is to be removed with its store code and test.

The code never reaches the server. Clients derive from it an invite ID and an encryption key.
The server keeps an opaque encrypted **parcel** and releases it only to the invited email.

All routes need a signed-in account. `id` is 32 lowercase hex characters. All opaque strings are
stored and returned as sent.

| Route | Who | Body | Success |
| --- | --- | --- | --- |
| `POST /v1/invites` | owner of `share` | `{id, share, email, parcel}` | `204` |
| `GET /v1/invites/{id}` | invited email | | `{owner, share, parcel}` |
| `POST /v1/invites/{id}/redeem` | invited email | `{sealed_key, proof}` | `204` |
| `DELETE /v1/invites/{id}` | owner of the share | | `204` |
| `PUT /v1/shares/{id}/ssh-key` | a member, own entry only | `{ssh_key}` | `204` |

`GET /v1/shares/{id}/members` also returns `proof` and `ssh_key` for each member, omitted if unset.

## Rules

- `owner` is the owner's account ID.
- `email` is compared ignoring case with the email in the caller's token, which must be verified
  where the server requires that. The invited person need not exist when the invite is made.
- An invite lasts 7 days from creation, set by the server. Expired ones are removed when found.
- Redeem is atomic and works once: it adds the caller as a viewer of the share with `sealed_key` and
  `proof`, then removes the invite. An existing member has both replaced. Their `ssh_key` is kept.
  The caller must have published a profile (`PUT /v1/me`).
- `GET` or redeem with a wrong email, an unknown ID or an expired invite: `404`, always the same.
- `POST` with an ID in use: `409`. For a share that is not the caller's: as other share routes.
- Deleting a share removes its invites. Removing a member removes that share's invites for their email.
- Limits: parcel 4 KiB, proof 1 KiB, ssh_key 2 KiB (`413`); 50 open invites per owner (`507`);
  the existing members-per-share limit applies at redeem (`507`).
- The owner redeeming their own invite gets `403`, and the invite is kept: it would replace the key
  they read the share with.
- Redeem without a published profile: `404`.
- An empty `parcel`, `proof` or `ssh_key`: `400`.
- `PUT /v1/shares/{id}/members/{account}` keeps a member's `ssh_key` and `proof`.
- `PUT /v1/me` keeps returning `{account, email}`.
- Apps already released must keep working: no other change to existing routes.
