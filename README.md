# devoidc

> Fournisseur OpenID Connect minimal pour le développement local : connecte n'importe quelle identité, sans mot de passe ni configuration.

🇬🇧 [English version](README.en.md)

## Ce que c'est

devoidc est un fournisseur d'identité OpenID Connect (OIDC) pensé pour le développement et les tests. Sa page de connexion demande une adresse email, et cette identité est connectée, sans mot de passe ni client à déclarer.

Il implémente ce qu'une application attend d'un fournisseur OIDC, et on le configure dans l'application exactement comme un vrai :

- document de découverte (`/.well-known/openid-configuration`) ;
- flux « authorization code », avec PKCE (`S256` et `plain`) et `nonce` ;
- jetons d'identité signés en RS256, publiés par un JWKS ;
- `userinfo` ;
- déconnexion (`end_session_endpoint`) ;
- jetons de déconnexion back-channel, à signer depuis les tests.

Il se présente sous deux formes : un **binaire** sans dépendance ni fichier de configuration, et un **paquet Go** à lancer dans le processus de test avec `httptest`.

## Ce que ça permet

- **Développer sans fournisseur externe** : plus besoin d'une forge, d'un Keycloak ou d'un compte Google pour se connecter à son application en local. Ça marche hors ligne, et la panne d'un service tiers ne bloque plus le développement.
- **Changer d'utilisateur en une seconde** : on tape une autre adresse et on se connecte avec un autre compte (admin, simple membre, compte inactif...). La page retient la dernière adresse utilisée.
- **Tester la connexion de bout en bout** : en mode `AutoLogin`, chaque demande d'autorisation connecte directement une identité choisie à l'avance, sans page à remplir. Les tests e2e traversent ainsi le vrai flux OIDC de l'application.
- **Tester les cas limites** : `Sign` signe des claims arbitraires (jeton expiré, mauvaise audience...) et `LogoutToken` produit un jeton de déconnexion back-channel valide.
- **Démarrer en une commande** : `go run`, `go install` ou une image Docker.

## Ce que ce n'est pas

- **Pas un fournisseur d'identité de production.** devoidc n'authentifie personne : n'importe qui peut se connecter sous n'importe quelle adresse. **Ne l'exposez jamais** sur un réseau accessible à d'autres personnes, ni devant une application qui contient de vraies données.
- **Pas un fournisseur conforme et complet.** Pas d'enregistrement de clients (tout `client_id` est accepté et le secret n'est pas vérifié), pas de contrôle des `redirect_uri`, pas de consentement, pas de `refresh_token`, pas de flux implicite ni `client_credentials`, pas de session côté fournisseur.
- **Pas persistant.** Codes, jetons et clé de signature vivent en mémoire. La clé change à chaque démarrage : les jetons émis avant un redémarrage ne sont plus valides (l'application télécharge à nouveau le JWKS en voyant un `kid` inconnu).
- **Pas un outil de test de conformité OIDC.** Pour éprouver une implémentation contre la norme, utilisez la [suite de certification OpenID](https://openid.net/certification/).

## Utilisation

### Binaire

```bash
go install github.com/Padiwa/devoidc/cmd/devoidc@latest
devoidc
```

Ou, sans l'installer :

```bash
go run github.com/Padiwa/devoidc/cmd/devoidc@latest
```

| Option | Défaut | Rôle |
|---|---|---|
| `-addr` | `localhost:3010` | adresse d'écoute |
| `-issuer` | déduit de chaque requête | URL de l'émetteur (`iss`), à fixer derrière un proxy HTTPS |
| `-auto-login` | | connecte cette adresse sans afficher la page de connexion |
| `-token-ttl` | `1h` | durée de vie des jetons d'identité et d'accès |

### Docker

```bash
docker build -t devoidc .
docker run --rm -p 127.0.0.1:3010:3010 devoidc
```

Le port n'est publié que sur la machine locale. L'émetteur est l'URL **utilisée par l'application** pour joindre devoidc ; le navigateur doit pouvoir joindre la même URL pour la page de connexion. `-issuer` permet de la fixer.

Le `client_id` et le `redirect_uri` envoyés à `/token` doivent être ceux de la demande d'autorisation, sinon l'échange échoue avec `invalid_grant`.

### Configurer l'application

| Paramètre | Valeur |
|---|---|
| Découverte | `http://localhost:3010/.well-known/openid-configuration` |
| Client ID | au choix (il devient l'audience `aud` du jeton) |
| Secret | au choix (non vérifié) |
| Scopes | `openid profile email` |

Claims émis : `sub` (l'adresse email), `email`, `email_verified` (toujours `true`), `name` et `preferred_username` (le nom saisi, sinon la partie de l'adresse avant `@`), plus `nonce` quand l'application en envoie un.

Exemple avec [Xolo](https://github.com/xolo-gateway/xolo) :

```bash
XOLO_HTTP_AUTHN_OIDC_PROVIDERS=dev
XOLO_HTTP_AUTHN_OIDC_PROVIDER_DEV_DISCOVERY_URL=http://localhost:3010/.well-known/openid-configuration
XOLO_HTTP_AUTHN_OIDC_PROVIDER_DEV_KEY=xolo
XOLO_HTTP_AUTHN_OIDC_PROVIDER_DEV_SECRET=xolo
XOLO_HTTP_AUTHN_OIDC_PROVIDER_DEV_LABEL="Dev OIDC"
XOLO_HTTP_AUTHN_OIDC_PROVIDER_DEV_SCOPES=openid,profile,email
```

### Dans des tests Go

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

	// Pointer l'application vers srv.URL + "/.well-known/openid-configuration".
	// L'émetteur est déduit de la requête : inutile de le connaître à l'avance.

	// Jeton de déconnexion back-channel pour alice :
	token, err := idp.LogoutToken(srv.URL, "alice@example.test", "my-client-id")
	// ...
}
```

| Option | Rôle |
|---|---|
| `Issuer` | URL de l'émetteur ; vide, elle est déduite de chaque requête |
| `Key` | clé RSA de signature ; vide, une clé est générée |
| `AutoLogin` | identité connectée sans page de connexion |
| `TokenTTL` | durée de vie des jetons (1 h par défaut) |

## Endpoints

| Méthode | Chemin | Rôle |
|---|---|---|
| `GET` | `/.well-known/openid-configuration` | document de découverte |
| `GET` | `/authorize` | page de connexion (ou redirection directe en `AutoLogin`) |
| `POST` | `/authorize` | valide la page et renvoie un code à l'application |
| `POST` | `/token` | échange le code contre les jetons |
| `GET`, `POST` | `/userinfo` | claims de l'identité du jeton d'accès |
| `GET` | `/jwks` | clé publique de signature |
| `GET`, `POST` | `/logout` | renvoie vers `post_logout_redirect_uri` |

## Développement

```bash
go test -race ./...
```

## Licence

[MIT](LICENSE)
