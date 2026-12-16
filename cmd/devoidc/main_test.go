package main

import "testing"

func TestBaseURL(t *testing.T) {
	for _, tc := range []struct{ issuer, addr, want string }{
		{"", "localhost:3010", "http://localhost:3010"},
		{"", ":3010", "http://localhost:3010"},
		{"", "0.0.0.0:3010", "http://localhost:3010"},
		{"", "[::]:3010", "http://localhost:3010"},
		{"", "192.0.2.1:3010", "http://192.0.2.1:3010"},
		{"https://idp.test/", ":3010", "https://idp.test"},
	} {
		if got := baseURL(tc.issuer, tc.addr); got != tc.want {
			t.Errorf("baseURL(%q, %q) = %q, want %q", tc.issuer, tc.addr, got, tc.want)
		}
	}
}
