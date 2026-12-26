# Later

## Keep Tosh standalone and self-hostable
- The app must be fully usable with no server. Sync stays optional.
- Anyone who wants sync hosts the server themselves.
- Sign-in through OIDC is optional and works with any provider. Token sign-in stays the default.
- Provide self-host instructions and a Docker Compose example for running Keycloak or Authentik.
- Do not bundle an identity provider into the Tosh server or tie Tosh to one company's setup.

## Company IT server (separate repository)
- Its deployment, identity provider and directory live there, not in this repo.
- That identity provider can also serve single sign-on for other company apps.
