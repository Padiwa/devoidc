// Command devoidc runs a minimal OpenID Connect provider for local
// development. See the README for the configuration of a relying party.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Padiwa/devoidc"
)

func main() {
	addr := flag.String("addr", "localhost:3010", "listen address")
	issuer := flag.String("issuer", "", "issuer URL (default: derived from each request)")
	email := flag.String("auto-login", "", "sign this email in without showing the login page")
	ttl := flag.Duration("token-ttl", time.Hour, "lifetime of ID and access tokens")
	flag.Parse()

	opts := devoidc.Options{Issuer: *issuer, TokenTTL: *ttl}
	if *email != "" {
		opts.AutoLogin = &devoidc.Identity{Email: *email}
	}

	idp := devoidc.New(opts)

	log.Printf("devoidc listening on %s", *addr)
	log.Printf("discovery: %s/.well-known/openid-configuration", baseURL(*issuer, *addr))
	if *email != "" {
		log.Printf("auto-login: every authorization signs %s in", *email)
	}

	srv := &http.Server{Addr: *addr, Handler: logRequests(idp), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// baseURL returns the URL to show for the provider: the issuer when set,
// otherwise one a local browser can open, even if addr listens everywhere.
func baseURL(issuer, addr string) string {
	if issuer != "" {
		return strings.TrimSuffix(issuer, "/")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "localhost"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s", r.Method, r.URL.Path)
		next.ServeHTTP(w, r)
	})
}
