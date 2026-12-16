// Package devoidc is a minimal OpenID Connect provider for development and
// tests. Its authorization page asks for an email address and signs in
// whoever is typed: no password, no client registration.
//
// It is NOT an identity provider to expose: it authenticates nobody.
//
// Run it as a binary (cmd/devoidc), or mount it in a test:
//
//	idp := devoidc.New(devoidc.Options{AutoLogin: &devoidc.Identity{Email: "alice@example.test"}})
//	srv := httptest.NewServer(idp)
//	defer srv.Close()
//	// discovery: srv.URL + "/.well-known/openid-configuration"
package devoidc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// BackchannelLogoutEvent is the event a logout token carries (OpenID Connect
// Back-Channel Logout 1.0).
const BackchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// Identity is the user devoidc signs in.
type Identity struct {
	Email string
	// Name defaults to the local part of Email.
	Name string
	// Subject defaults to Email.
	Subject string
}

func (i Identity) subject() string {
	if i.Subject != "" {
		return i.Subject
	}
	return i.Email
}

// Claims returns the identity claims shared by the ID token and userinfo.
func (i Identity) Claims() jwt.MapClaims {
	name := i.Name
	if name == "" {
		name, _, _ = strings.Cut(i.Email, "@")
	}
	return jwt.MapClaims{
		"sub":                i.subject(),
		"email":              i.Email,
		"email_verified":     true,
		"name":               name,
		"preferred_username": name,
	}
}

// Options configures a Provider. The zero value is usable.
type Options struct {
	// Issuer is the issuer URL. When empty, it is derived from each request
	// (scheme and host), which suits httptest servers and localhost.
	Issuer string
	// Key signs the tokens. When nil, an RSA key is generated.
	Key *rsa.PrivateKey
	// AutoLogin, when set, signs this identity in without showing the
	// authorization page: meant for automated tests.
	AutoLogin *Identity
	// TokenTTL is the lifetime of ID and access tokens. Defaults to one hour.
	TokenTTL time.Duration
}

type grant struct {
	identity      Identity
	clientID      string
	redirectURI   string
	nonce         string
	codeChallenge string
	method        string
	issuer        string
	expires       time.Time
}

// Provider is an http.Handler serving the OpenID Connect endpoints.
type Provider struct {
	opts  Options
	key   *rsa.PrivateKey
	keyID string
	mux   *http.ServeMux

	mu     sync.Mutex
	codes  map[string]grant
	tokens map[string]accessToken
	last   Identity
}

type accessToken struct {
	identity Identity
	expires  time.Time
}

// New returns a Provider. It panics only if no RSA key can be generated.
func New(opts Options) *Provider {
	key := opts.Key
	if key == nil {
		var err error
		key, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
	}
	if opts.TokenTTL <= 0 {
		opts.TokenTTL = time.Hour
	}
	opts.Issuer = strings.TrimSuffix(opts.Issuer, "/")

	p := &Provider{
		opts: opts,
		key:  key,
		// The key id follows the key: a relying party that cached a previous
		// key set sees an unknown kid and downloads it again.
		keyID:  keyID(&key.PublicKey),
		codes:  map[string]grant{},
		tokens: map[string]accessToken{},
	}

	p.mux = http.NewServeMux()
	p.mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	p.mux.HandleFunc("GET /authorize", p.authorizeForm)
	p.mux.HandleFunc("POST /authorize", p.authorize)
	p.mux.HandleFunc("POST /token", p.token)
	p.mux.HandleFunc("GET /userinfo", p.userinfo)
	p.mux.HandleFunc("POST /userinfo", p.userinfo)
	p.mux.HandleFunc("GET /jwks", p.jwks)
	p.mux.HandleFunc("GET /logout", p.logout)
	p.mux.HandleFunc("POST /logout", p.logout)

	return p
}

// ServeHTTP implements http.Handler.
func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration", "/token", "/userinfo", "/jwks":
		// Browser applications (public clients) call these from any origin.
		// /authorize and /logout are navigations and need no CORS.
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
			// "*" would not cover Authorization.
			if headers := r.Header.Get("Access-Control-Request-Headers"); headers != "" {
				w.Header().Set("Access-Control-Allow-Headers", headers)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	p.mux.ServeHTTP(w, r)
}

// KeyID returns the kid of the signing key.
func (p *Provider) KeyID() string { return p.keyID }

// Sign signs arbitrary claims with the provider key, for tests that need a
// token devoidc would not issue on its own (expired, foreign audience...).
func (p *Provider) Sign(claims jwt.Claims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = p.keyID
	return token.SignedString(p.key)
}

// LogoutToken signs a back-channel logout token for subject and audience.
func (p *Provider) LogoutToken(issuer, subject, audience string) (string, error) {
	now := time.Now()
	return p.Sign(jwt.MapClaims{
		"iss": issuer, "aud": audience, "sub": subject,
		"jti": randomString(), "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(),
		"events": map[string]any{BackchannelLogoutEvent: map[string]any{}},
	})
}

func (p *Provider) issuer(r *http.Request) string {
	if p.opts.Issuer != "" {
		return p.opts.Issuer
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (p *Provider) discovery(w http.ResponseWriter, r *http.Request) {
	iss := p.issuer(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                iss,
		"authorization_endpoint":                iss + "/authorize",
		"token_endpoint":                        iss + "/token",
		"userinfo_endpoint":                     iss + "/userinfo",
		"jwks_uri":                              iss + "/jwks",
		"end_session_endpoint":                  iss + "/logout",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":      []string{"S256", "plain"},
		"scopes_supported":                      []string{"openid", "profile", "email"},
		"claims_supported":                      []string{"sub", "email", "email_verified", "name", "preferred_username", "nonce"},
	})
}

var loginPage = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>devoidc</title>
<style>body{font-family:system-ui,sans-serif;max-width:24rem;margin:4rem auto;padding:0 1rem}input,button{display:block;width:100%;margin:.4rem 0 1rem;padding:.5rem;box-sizing:border-box}small{color:#666}</style>
</head><body>
<h1>devoidc</h1>
<p><small>Development identity provider: whoever you type is signed in.</small></p>
<form method="post">
{{range $k, $v := .Hidden}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}
<label>Email<input name="email" type="email" required autofocus value="{{.Last.Email}}"></label>
<label>Name (optional)<input name="name" value="{{.Last.Name}}"></label>
<button type="submit">Sign in</button>
</form>
</body></html>`))

var authorizeParams = []string{"client_id", "redirect_uri", "state", "nonce", "code_challenge", "code_challenge_method"}

func (p *Provider) authorizeForm(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if _, err := redirectTarget(q.Get("redirect_uri")); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if q.Get("client_id") == "" {
		http.Error(w, "missing client_id", http.StatusBadRequest)
		return
	}

	if p.opts.AutoLogin != nil {
		p.issueCode(w, r, q, *p.opts.AutoLogin)
		return
	}

	p.mu.Lock()
	last := p.last
	p.mu.Unlock()

	hidden := map[string]string{}
	for _, k := range authorizeParams {
		if v := q.Get(k); v != "" {
			hidden[k] = v
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = loginPage.Execute(w, map[string]any{"Hidden": hidden, "Last": last})
}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	email := strings.TrimSpace(r.PostForm.Get("email"))
	if email == "" {
		http.Error(w, "missing email", http.StatusBadRequest)
		return
	}

	id := Identity{Email: email, Name: strings.TrimSpace(r.PostForm.Get("name"))}
	p.mu.Lock()
	p.last = id
	p.mu.Unlock()

	p.issueCode(w, r, r.PostForm, id)
}

func (p *Provider) issueCode(w http.ResponseWriter, r *http.Request, params url.Values, id Identity) {
	target, err := redirectTarget(params.Get("redirect_uri"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if params.Get("client_id") == "" {
		http.Error(w, "missing client_id", http.StatusBadRequest)
		return
	}

	method := params.Get("code_challenge_method")
	if params.Get("code_challenge") != "" && method == "" {
		method = "plain"
	}
	if method != "" && method != "plain" && method != "S256" {
		http.Error(w, "unsupported code_challenge_method", http.StatusBadRequest)
		return
	}

	code := randomString()
	p.mu.Lock()
	p.purgeExpired()
	p.codes[code] = grant{
		identity:      id,
		clientID:      params.Get("client_id"),
		redirectURI:   params.Get("redirect_uri"),
		nonce:         params.Get("nonce"),
		codeChallenge: params.Get("code_challenge"),
		method:        method,
		issuer:        p.issuer(r),
		expires:       time.Now().Add(5 * time.Minute),
	}
	p.mu.Unlock()

	query := target.Query()
	query.Set("code", code)
	if state := params.Get("state"); state != "" {
		query.Set("state", state)
	}
	target.RawQuery = query.Encode()

	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" {
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}

	code := r.PostForm.Get("code")
	p.mu.Lock()
	g, known := p.codes[code]
	delete(p.codes, code)
	p.mu.Unlock()

	if !known || time.Now().After(g.expires) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if r.PostForm.Get("redirect_uri") != g.redirectURI {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if !sameClient(r, g.clientID) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if !verifyPKCE(g, r.PostForm.Get("code_verifier")) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}

	now := time.Now()
	claims := g.identity.Claims()
	claims["iss"] = g.issuer
	claims["aud"] = g.clientID
	claims["iat"] = now.Unix()
	claims["auth_time"] = now.Unix()
	claims["exp"] = now.Add(p.opts.TokenTTL).Unix()
	if g.nonce != "" {
		claims["nonce"] = g.nonce
	}

	idToken, err := p.Sign(claims)
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}

	access := randomString()
	p.mu.Lock()
	p.purgeExpired()
	p.tokens[access] = accessToken{identity: g.identity, expires: now.Add(p.opts.TokenTTL)}
	p.mu.Unlock()

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(p.opts.TokenTTL.Seconds()),
		"id_token":     idToken,
		"scope":        "openid profile email",
	})
}

func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "missing bearer token", http.StatusUnauthorized)
		return
	}

	p.mu.Lock()
	at, known := p.tokens[token]
	p.mu.Unlock()

	if !known || time.Now().After(at.expires) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}

	writeJSON(w, http.StatusOK, at.identity.Claims())
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": p.keyID, "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(p.key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.key.E)).Bytes()),
	}}})
}

func (p *Provider) logout(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if target, err := redirectTarget(r.Form.Get("post_logout_redirect_uri")); err == nil {
		if state := r.Form.Get("state"); state != "" {
			q := target.Query()
			q.Set("state", state)
			target.RawQuery = q.Encode()
		}
		http.Redirect(w, r, target.String(), http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("signed out\n"))
}

// purgeExpired drops expired codes and access tokens. p.mu must be held.
func (p *Provider) purgeExpired() {
	now := time.Now()
	maps.DeleteFunc(p.codes, func(_ string, g grant) bool { return now.After(g.expires) })
	maps.DeleteFunc(p.tokens, func(_ string, t accessToken) bool { return now.After(t.expires) })
}

// sameClient reports whether the token request comes from clientID. The secret
// is not checked.
func sameClient(r *http.Request, clientID string) bool {
	user, _, ok := r.BasicAuth()
	if !ok || user == "" {
		return r.PostForm.Get("client_id") == clientID
	}
	if user == clientID {
		return true // some clients skip the encoding below
	}
	// RFC 6749, section 2.3.1: the client id is form-encoded in Basic auth.
	decoded, err := url.QueryUnescape(user)
	return err == nil && decoded == clientID
}

func verifyPKCE(g grant, verifier string) bool {
	if g.codeChallenge == "" {
		return true
	}
	expected := verifier
	if g.method == "S256" {
		sum := sha256.Sum256([]byte(verifier))
		expected = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	return verifier != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(g.codeChallenge)) == 1
}

type badRequest string

func (e badRequest) Error() string { return string(e) }

func redirectTarget(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, badRequest("missing redirect_uri")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, badRequest("invalid redirect_uri")
	}
	return u, nil
}

func keyID(pub *rsa.PublicKey) string {
	sum := sha256.Sum256(pub.N.Bytes())
	return base64.RawURLEncoding.EncodeToString(sum[:8])
}

func oauthError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomString() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
