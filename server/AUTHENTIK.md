# Account sign-in with Authentik

Any OpenID Connect provider with PKCE, refresh tokens and RS256 works. These are the Authentik steps.

## In Authentik

1. **Applications → Providers → Create → OAuth2/OpenID Provider**, name `tosh`:
   - Client type: **Public** (there is no client secret)
   - Client ID: `tosh`
   - Redirect URI, matching mode **Regex**: `http://127\.0\.0\.1:\d+/callback`
   - Signing key: any RSA certificate. Without one, tokens cannot be verified.
   - Scopes: `openid`, `profile`, `email`, `offline_access`
   - Access token validity: 5 to 10 minutes. This is how long a disabled user can still sync.
   - Refresh token validity: 30 days. A device unused for longer asks to sign in again.
2. **Applications → Create**, name `Tosh`, slug `tosh`, using that provider.
3. **Directory → Groups**: create `tosh-users`, add people, and bind the group to the application.

## On the sync server

```sh
TOSH_OIDC_ISSUER=https://auth.example.com/application/o/tosh/
TOSH_OIDC_CLIENT_ID=tosh
TOSH_OIDC_GROUP=tosh-users
```

The issuer must match the provider's **OpenID Configuration Issuer** exactly, including the final `/`.

## In the app

macOS shows the sign-in page in the system's own window over Tosh; other systems use the
default browser. Both return to the loopback redirect above. Disabling someone in Authentik
ends their sync when the current access token expires.

## What sign-in does not do

It decides who may sync. The vault is still encrypted with the master password, which the
server and Authentik never see. A forgotten password needs the recovery key.
