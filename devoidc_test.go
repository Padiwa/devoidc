package devoidc_test

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Padiwa/devoidc"
	"github.com/golang-jwt/jwt/v5"
)

const (
	clientID    = "my-app"
	redirectURI = "http://app.test/callback"
)

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type discoveryDoc struct {
	Issuer   string `json:"issuer"`
	Authz    string `json:"authorization_endpoint"`
	Token    string `json:"token_endpoint"`
	UserInfo string `json:"userinfo_endpoint"`
	JWKS     string `json:"jwks_uri"`
	Logout   string `json:"end_session_endpoint"`
}

func discover(t *testing.T, base string) discoveryDoc {
	t.Helper()
	var d discoveryDoc
	getJSON(t, base+"/.well-known/openid-configuration", &d)
	if d.Issuer != base {
		t.Fatalf("issuer = %q, want %q", d.Issuer, base)
	}
	return d
}

func getJSON(t *testing.T, u string, v any) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", u, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatal(err)
	}
}

// codeFrom follows an authorization response and returns the code, checking
// the state is echoed.
func codeFrom(t *testing.T, resp *http.Response, state string) string {
	t.Helper()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("authorization: status %d: %s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := loc.Scheme + "://" + loc.Host + loc.Path; got != redirectURI {
		t.Fatalf("redirected to %q, want %q", got, redirectURI)
	}
	if loc.Query().Get("state") != state {
		t.Fatalf("state = %q, want %q", loc.Query().Get("state"), state)
	}
	return loc.Query().Get("code")
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	Error       string `json:"error"`
}

func exchange(t *testing.T, d discoveryDoc, form url.Values) (int, tokenResponse) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, d.Token, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, "any-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var tr tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, tr
}

// verify checks the ID token signature against the published JWKS, as a
// relying party would.
func verify(t *testing.T, d discoveryDoc, raw string) jwt.MapClaims {
	t.Helper()
	var set struct {
		Keys []struct{ Kid, N, E string } `json:"keys"`
	}
	getJSON(t, d.JWKS, &set)

	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(raw, claims, func(tok *jwt.Token) (any, error) {
		for _, k := range set.Keys {
			if k.Kid == tok.Header["kid"] {
				n, _ := base64.RawURLEncoding.DecodeString(k.N)
				e, _ := base64.RawURLEncoding.DecodeString(k.E)
				return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
			}
		}
		return nil, fmt.Errorf("unknown kid %v", tok.Header["kid"])
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(d.Issuer), jwt.WithAudience(clientID))
	if err != nil {
		t.Fatalf("id token: %v", err)
	}
	return claims
}

func TestLoginFormFlow(t *testing.T) {
	srv := httptest.NewServer(devoidc.New(devoidc.Options{}))
	defer srv.Close()
	d := discover(t, srv.URL)

	verifier := "a-code-verifier-long-enough-for-pkce-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authz := url.Values{
		"client_id": {clientID}, "redirect_uri": {redirectURI}, "response_type": {"code"},
		"scope": {"openid email"}, "state": {"st"}, "nonce": {"n0nce"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}

	// The page is a form carrying the request parameters.
	resp, err := http.Get(d.Authz + "?" + authz.Encode())
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{`name="email"`, `name="nonce" value="n0nce"`, `name="code_challenge"`} {
		if !strings.Contains(string(page), want) {
			t.Fatalf("login page lacks %s", want)
		}
	}

	form := url.Values{}
	for k, v := range authz {
		form[k] = v
	}
	form.Set("email", "alice@example.test")
	form.Set("name", "Alice")
	resp, err = noRedirect.PostForm(d.Authz, form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	code := codeFrom(t, resp, "st")

	// A wrong verifier is refused and burns the code.
	status, tr := exchange(t, d, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {"wrong"}})
	if status != http.StatusBadRequest || tr.Error != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %q", status, tr.Error)
	}

	// Again, with the right verifier.
	resp, err = noRedirect.PostForm(d.Authz, form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	code = codeFrom(t, resp, "st")
	status, tr = exchange(t, d, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}})
	if status != http.StatusOK {
		t.Fatalf("token: %d %q", status, tr.Error)
	}

	claims := verify(t, d, tr.IDToken)
	for k, want := range map[string]any{"sub": "alice@example.test", "email": "alice@example.test", "name": "Alice", "nonce": "n0nce", "email_verified": true} {
		if claims[k] != want {
			t.Errorf("claim %s = %v, want %v", k, claims[k], want)
		}
	}

	// The code is single use.
	status, _ = exchange(t, d, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}})
	if status != http.StatusBadRequest {
		t.Fatalf("replayed code: %d", status)
	}

	// userinfo answers for the access token.
	req, _ := http.NewRequest(http.MethodGet, d.UserInfo, nil)
	req.Header.Set("Authorization", "Bearer "+tr.AccessToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&info)
	resp.Body.Close()
	if info["email"] != "alice@example.test" {
		t.Fatalf("userinfo = %v", info)
	}

	// The page remembers the last identity.
	resp, _ = http.Get(d.Authz + "?" + authz.Encode())
	page, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), `value="alice@example.test"`) {
		t.Fatal("login page does not prefill the last email")
	}
}

func TestAutoLogin(t *testing.T) {
	srv := httptest.NewServer(devoidc.New(devoidc.Options{AutoLogin: &devoidc.Identity{Email: "bot@example.test", Subject: "bot-1"}}))
	defer srv.Close()
	d := discover(t, srv.URL)

	resp, err := noRedirect.Get(d.Authz + "?" + url.Values{"client_id": {clientID}, "redirect_uri": {redirectURI}, "state": {"s"}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	code := codeFrom(t, resp, "s")

	status, tr := exchange(t, d, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}})
	if status != http.StatusOK {
		t.Fatalf("token: %d %q", status, tr.Error)
	}
	if claims := verify(t, d, tr.IDToken); claims["sub"] != "bot-1" || claims["name"] != "bot" {
		t.Fatalf("claims = %v", claims)
	}
}

func TestRejections(t *testing.T) {
	srv := httptest.NewServer(devoidc.New(devoidc.Options{}))
	defer srv.Close()
	d := discover(t, srv.URL)

	for _, uri := range []string{"", "/relative", "javascript:alert(1)"} {
		resp, err := http.Get(d.Authz + "?" + url.Values{"redirect_uri": {uri}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("redirect_uri %q: %d", uri, resp.StatusCode)
		}
	}

	if status, tr := exchange(t, d, url.Values{"grant_type": {"password"}}); status != http.StatusBadRequest || tr.Error != "unsupported_grant_type" {
		t.Errorf("password grant: %d %q", status, tr.Error)
	}
	if status, tr := exchange(t, d, url.Values{"grant_type": {"authorization_code"}, "code": {"unknown"}}); status != http.StatusBadRequest || tr.Error != "invalid_grant" {
		t.Errorf("unknown code: %d %q", status, tr.Error)
	}

	req, _ := http.NewRequest(http.MethodGet, d.UserInfo, nil)
	req.Header.Set("Authorization", "Bearer unknown")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unknown access token: %d", resp.StatusCode)
	}
}

func TestLogout(t *testing.T) {
	srv := httptest.NewServer(devoidc.New(devoidc.Options{}))
	defer srv.Close()
	d := discover(t, srv.URL)

	resp, err := noRedirect.Get(d.Logout + "?" + url.Values{"post_logout_redirect_uri": {"http://app.test/bye"}, "state": {"x"}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://app.test/bye?state=x" {
		t.Fatalf("logout: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestLogoutToken(t *testing.T) {
	idp := devoidc.New(devoidc.Options{})
	srv := httptest.NewServer(idp)
	defer srv.Close()
	d := discover(t, srv.URL)

	raw, err := idp.LogoutToken(srv.URL, "alice", clientID)
	if err != nil {
		t.Fatal(err)
	}
	claims := verify(t, d, raw)
	events, _ := claims["events"].(map[string]any)
	if _, ok := events[devoidc.BackchannelLogoutEvent]; !ok || claims["jti"] == "" {
		t.Fatalf("logout token claims = %v", claims)
	}
	if _, ok := claims["nonce"]; ok {
		t.Fatal("a logout token must not carry a nonce")
	}
}

func TestTokenTTL(t *testing.T) {
	srv := httptest.NewServer(devoidc.New(devoidc.Options{AutoLogin: &devoidc.Identity{Email: "a@b.test"}, TokenTTL: time.Minute}))
	defer srv.Close()
	d := discover(t, srv.URL)

	resp, _ := noRedirect.Get(d.Authz + "?" + url.Values{"client_id": {clientID}, "redirect_uri": {redirectURI}}.Encode())
	resp.Body.Close()
	_, tr := exchange(t, d, url.Values{"grant_type": {"authorization_code"}, "code": {codeFrom(t, resp, "")}, "redirect_uri": {redirectURI}})
	exp, _ := verify(t, d, tr.IDToken).GetExpirationTime()
	if left := time.Until(exp.Time); left > time.Minute || left < 50*time.Second {
		t.Fatalf("token expires in %s, want about 1m", left)
	}
}

func TestTokenRequestMustMatchAuthorization(t *testing.T) {
	srv := httptest.NewServer(devoidc.New(devoidc.Options{AutoLogin: &devoidc.Identity{Email: "a@b.test"}}))
	defer srv.Close()
	d := discover(t, srv.URL)

	const urlID = "http://app.test/id"
	for _, tc := range []struct {
		name, authorized, basic, posted, redirect string
		want                                      int
	}{
		{"encoded basic", urlID, url.QueryEscape(urlID), "", redirectURI, http.StatusOK},
		{"raw basic", "a+b", "a+b", "", redirectURI, http.StatusOK},
		{"public client", clientID, "", clientID, redirectURI, http.StatusOK},
		{"other basic client", clientID, "other", "", redirectURI, http.StatusBadRequest},
		{"other public client", clientID, "", "other", redirectURI, http.StatusBadRequest},
		{"no client", clientID, "", "", redirectURI, http.StatusBadRequest},
		{"no redirect_uri", clientID, clientID, "", "", http.StatusBadRequest},
		{"other redirect_uri", clientID, clientID, "", "http://other.test/", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := noRedirect.Get(d.Authz + "?" + url.Values{"client_id": {tc.authorized}, "redirect_uri": {redirectURI}}.Encode())
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()

			form := url.Values{"grant_type": {"authorization_code"}, "code": {codeFrom(t, resp, "")}}
			if tc.posted != "" {
				form.Set("client_id", tc.posted)
			}
			if tc.redirect != "" {
				form.Set("redirect_uri", tc.redirect)
			}
			req, _ := http.NewRequest(http.MethodPost, d.Token, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.basic != "" {
				req.SetBasicAuth(tc.basic, "any-secret")
			}
			resp, err = http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var tr tokenResponse
			if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d %q, want %d", resp.StatusCode, tr.Error, tc.want)
			}
			if tc.want != http.StatusOK {
				if tr.Error != "invalid_grant" {
					t.Fatalf("error = %q, want invalid_grant", tr.Error)
				}
				return
			}
			claims := jwt.MapClaims{}
			if _, _, err := jwt.NewParser().ParseUnverified(tr.IDToken, claims); err != nil {
				t.Fatal(err)
			}
			if claims["aud"] != tc.authorized {
				t.Fatalf("aud = %v, want %q", claims["aud"], tc.authorized)
			}
		})
	}
}

func TestMissingClientID(t *testing.T) {
	srv := httptest.NewServer(devoidc.New(devoidc.Options{}))
	defer srv.Close()

	resp, err := noRedirect.Get(srv.URL + "/authorize?" + url.Values{"redirect_uri": {redirectURI}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("GET: %d", resp.StatusCode)
	}
	resp, err = noRedirect.PostForm(srv.URL+"/authorize", url.Values{"redirect_uri": {redirectURI}, "email": {"a@b.test"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("POST: %d", resp.StatusCode)
	}
}

func TestCORS(t *testing.T) {
	srv := httptest.NewServer(devoidc.New(devoidc.Options{}))
	defer srv.Close()
	d := discover(t, srv.URL)

	for _, u := range []string{srv.URL + "/.well-known/openid-configuration", d.Token, d.UserInfo, d.JWKS} {
		req, _ := http.NewRequest(http.MethodOptions, u, nil)
		req.Header.Set("Origin", "http://spa.test")
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Headers", "authorization")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "*" ||
			resp.Header.Get("Access-Control-Allow-Headers") != "authorization" {
			t.Errorf("preflight %s: %d %v", u, resp.StatusCode, resp.Header)
		}
	}

	// Errors must be readable by the application too.
	resp, err := http.Get(d.UserInfo)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("userinfo: %d %v", resp.StatusCode, resp.Header)
	}
}

func TestLogoutPost(t *testing.T) {
	srv := httptest.NewServer(devoidc.New(devoidc.Options{}))
	defer srv.Close()

	resp, err := noRedirect.PostForm(srv.URL+"/logout", url.Values{"post_logout_redirect_uri": {"http://app.test/bye"}, "state": {"x"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://app.test/bye?state=x" {
		t.Fatalf("logout: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}
