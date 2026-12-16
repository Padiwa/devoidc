# devoidc

> Minimal OpenID Connect provider for local development: signs in any identity, no password, no configuration.

🇫🇷 [Version française](README.md)

## What it is

devoidc is an OpenID Connect (OIDC) identity provider built for development and tests. Its login page asks for an email address and signs that identity in, with no password and no client to register.

It implements what an application expects from an OIDC provider, and the application is configured against it exactly like a real one:

- discovery document (`/.well-known/openid-configuration`);
- authorization code flow, with PKCE (`S256` and `plain`) and `nonce`;
- ID tokens signed with RS256, published through a JWKS;
- `userinfo`;
- logout (`end_session_endpoint`);
- back-channel logout tokens, signed on demand from tests.

It comes in two forms: a **binary** with no dependency and no configuration file, and a **Go package** to run inside the test process with `httptest`.

## What it lets you do

- **Develop without an external provider**: no forge, Keycloak or Google account needed to sign into your application locally. It works offline, and a third-party outage no longer blocks development.
- **Switch users in a second**: type another address and you are signed in as another account (admin, plain member, inactive account...). The page remembers the last address used.
- **Test sign-in end to end**: in `AutoLogin` mode, every authorization request signs a predefined identity in at once, with no page to fill. End-to-end tests go through the application's real OIDC flow.
- **Test edge cases**: `Sign` signs arbitrary claims (expired token, wrong audience...) and `LogoutToken` produces a valid back-channel logout token.
- **Start in one command**: `go run`, `go install` or a Docker image.

## What it is not

- **Not a production identity provider.** devoidc authenticates nobody: anyone can sign in under any address. **Never expose it** on a network other people can reach, nor in front of an application holding real data.
- **Not a complete, compliant provider.** No client registration (any `client_id` is accepted and the secret is not checked), no `redirect_uri` allowlist, no consent, no `refresh_token`, no implicit or `client_credentials` flow, no provider-side session.
- **Not persistent.** Codes, tokens and the signing key live in memory. The key changes at each start: tokens issued before a restart are no longer valid (the application downloads the JWKS again when it sees an unknown `kid`).
- **Not an OIDC conformance tool.** To test an implementation against the specification, use the [OpenID certification suite](https://openid.net/certification/).

## Usage

### Binary

```bash
go install github.com/Padiwa/devoidc/cmd/devoidc@latest
devoidc
```

Or, without installing it:

```bash
go run github.com/Padiwa/devoidc/cmd/devoidc@latest
```

| Flag | Default | Purpose |
|---|---|---|
| `-addr` | `localhost:3010` | listen address |
| `-issuer` | derived from each request | issuer URL (`iss`), to set behind an HTTPS proxy |
| `-auto-login` | | signs this address in without showing the login page |
| `-token-ttl` | `1h` | lifetime of ID and access tokens |

### Docker

```bash
docker build -t devoidc .
docker run --rm -p 127.0.0.1:3010:3010 devoidc
```

The port is published on the local machine only. The issuer is the URL **the application uses** to reach devoidc; the browser must reach that same URL for the login page. `-issuer` sets it explicitly.

The `client_id` and `redirect_uri` sent to `/token` must be those of the authorization request, otherwise the exchange fails with `invalid_grant`.

### Configuring the application

| Setting | Value |
|---|---|
| Discovery | `http://localhost:3010/.well-known/openid-configuration` |
| Client ID | anything (it becomes the token audience `aud`) |
| Secret | anything (not checked) |
| Scopes | `openid profile email` |

Issued claims: `sub` (the email address), `email`, `email_verified` (always `true`), `name` and `preferred_username` (the name typed, otherwise the part of the address before `@`), plus `nonce` when the application sends one.

Example with [Xolo](https://github.com/xolo-gateway/xolo):

```bash
XOLO_HTTP_AUTHN_OIDC_PROVIDERS=dev
XOLO_HTTP_AUTHN_OIDC_PROVIDER_DEV_DISCOVERY_URL=http://localhost:3010/.well-known/openid-configuration
XOLO_HTTP_AUTHN_OIDC_PROVIDER_DEV_KEY=xolo
XOLO_HTTP_AUTHN_OIDC_PROVIDER_DEV_SECRET=xolo
XOLO_HTTP_AUTHN_OIDC_PROVIDER_DEV_LABEL="Dev OIDC"
XOLO_HTTP_AUTHN_OIDC_PROVIDER_DEV_SCOPES=openid,profile,email
```

### In Go tests

```go
import (
	"net/http/httptest"

	"github.com/Padiwa/devoidc"
)

func TestLogin(t *testing.T) {
	idp := devoidc.New(devoidc.Options{
		AutoLogin: &devoidc.Identity{Email: "alice@example.test"},
	})
	srv := httptest.NewServer(idp)
	defer srv.Close()

	// Point the application at srv.URL + "/.well-known/openid-configuration".
	// The issuer is derived from the request: no need to know it in advance.

	// Back-channel logout token for alice:
	token, err := idp.LogoutToken(srv.URL, "alice@example.test", "my-client-id")
	// ...
}
```

| Option | Purpose |
|---|---|
| `Issuer` | issuer URL; when empty, derived from each request |
| `Key` | RSA signing key; when nil, one is generated |
| `AutoLogin` | identity signed in without the login page |
| `TokenTTL` | token lifetime (1 h by default) |

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/.well-known/openid-configuration` | discovery document |
| `GET` | `/authorize` | login page (or immediate redirect in `AutoLogin`) |
| `POST` | `/authorize` | submits the page and sends a code back to the application |
| `POST` | `/token` | exchanges the code for tokens |
| `GET`, `POST` | `/userinfo` | claims of the access token's identity |
| `GET` | `/jwks` | public signing key |
| `GET`, `POST` | `/logout` | redirects to `post_logout_redirect_uri` |

## Development

```bash
go test -race ./...
```

## License

[MIT](LICENSE)
