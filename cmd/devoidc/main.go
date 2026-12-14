// Command devoidc runs a minimal OpenID Connect provider for local
// development. See the README for the configuration of a relying party.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/Padiwa/devoidc"
)

func main() {
	addr := flag.String("addr", "localhost:3010", "listen address")
	issuer := flag.String("issuer", "", "issuer URL (default: http://<addr>)")
	email := flag.String("auto-login", "", "sign this email in without showing the login page")
	ttl := flag.Duration("token-ttl", time.Hour, "lifetime of ID and access tokens")
	flag.Parse()

	if *issuer == "" {
		*issuer = "http://" + *addr
	}

	opts := devoidc.Options{Issuer: *issuer, TokenTTL: *ttl}
	if *email != "" {
		opts.AutoLogin = &devoidc.Identity{Email: *email}
	}

	idp := devoidc.New(opts)

	log.Printf("devoidc listening on %s", *addr)
	log.Printf("discovery: %s/.well-known/openid-configuration", *issuer)
	if *email != "" {
		log.Printf("auto-login: every authorization signs %s in", *email)
	}

	srv := &http.Server{Addr: *addr, Handler: logRequests(idp), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s", r.Method, r.URL.Path)
		next.ServeHTTP(w, r)
	})
}
