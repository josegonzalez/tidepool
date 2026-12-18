# #41 OIDC issuer

## What the PRD said

§7.19.3 said Tidepool signs a short-lived identity token for each server with the claims `user`, `template` and `vm`, published under its issuer URL with a JWKS endpoint, and §7.19.2 that a secret store names "the role or audience" its tokens are accepted under. §8.7.1 gave the token's lifetime as "short-lived", and §13.12 listed `POST /agent/identity-token` (mTLS) on the agent listener and `GET /.well-known/openid-configuration` and `/oidc/jwks` on the main listener. Nothing said what the issuer URL is, how the audience is chosen, what the claims hold (names or ids), how long a token lasts, how the keys are named, how long the documents may be cached, or what happens without a `public_url`.

## What was done

The issuer is `server.public_url` without a trailing slash, read per request, so a reload applies at once; with `public_url` empty, discovery and the JWKS answer `404` and the token route `503 issuer_unset`. The server warns when `public_url` is `http`, at startup or on a reload that changes it, since AWS, GCP and Azure accept only https issuers. Public routes no longer slide the session, so these publicly cached documents never carry the session cookie. Both documents are public, in the route policy, and sent with `Cache-Control: public, max-age=3600`.

Tokens are JWTs signed RS256 with the OIDC signing key, using the standard library only, valid for 10 minutes, with `iss`, `sub` (`vm:<id>`), `aud`, `iat`, `nbf` (both the time issued), `exp`, `jti`, `user` (the owner's username), `template` (the template's name), `vm` (the server's id) and `store` (the store's name). The header's `kid` and the JWKS name each key by its `pki_keys` fingerprint, and the JWKS is a list, so rotation (#127) can publish a second key.

The agent asks for a token for a secret store by name (`{"store": "<name>"}`), and the token's single `aud` is the audience that store's configuration names; the agent never picks the audience. The server is looked up first, then the store for that server, so a store the server doesn't use is refused like one that doesn't exist and an agent can't learn which stores exist. The audience alone doesn't bind a token to one server's secrets: a store's trust policy must check `sub`, `user` and `template` too, and each store should have its own audience where its backend allows it. Host agents are refused (`403 not_a_server`), an agent may get 30 tokens a minute, counting only tokens issued (`429 rate_limited`), and each token is audited as `oidc_token.issue` with its `jti`, subject, audience, store, key and expiry, never the token; a token whose entry can't be written isn't handed out.

Servers (#39) and secret stores (#68) don't exist yet, so the route takes two lookups, server id to owner and template, and the server and a store name to the audience, and the server wires neither: until #39 wires its lookup every request is answered `404 unknown_server`, and until #68 wires its own, `404 unknown_store`. The signing function takes an explicit audience, so #68 and the gateway tokens of §7.19.5 (M11) can use it directly.

PRD sections updated: §7.19.2 (a store names its audience), §7.19.3 (issuer, token, audience, store policies, keys, limits and audit), §7.26.1 (public routes don't slide the session), §8.7.1 (10 minutes) and §13.12.

## Why

The user chose the claims, the store-named audience and the 10-minute lifetime, and the lead approved the issuer URL, the cache headers, the key ids, the per-agent limit and the lookups that answer unknown until #39 and #68 (2026-12-17). Letting the server fill in the audience from the store's configuration, for stores the server uses, means a compromised server can only get tokens for its own stores; the reviews of #131 asked for the store lookup to take the server, the `store` claim, the lookup order and the guidance on store policies. Server ids rather than names go in `vm` because names are reused after termination. The standard library is enough for RS256, so no JOSE dependency was added; the tests verify tokens against the published JWKS with an independent verifier.
