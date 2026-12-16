package devoidc

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestExpiredEntriesArePurged(t *testing.T) {
	p := New(Options{AutoLogin: &Identity{Email: "a@b.test"}})
	past, future := time.Now().Add(-time.Second), time.Now().Add(time.Hour)
	p.codes["old"] = grant{expires: past}
	p.codes["live"] = grant{expires: future}
	p.tokens["old"] = accessToken{expires: past}
	p.tokens["live"] = accessToken{expires: future}

	p.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/authorize?client_id=app&redirect_uri=http://app.test/", nil))

	if _, ok := p.codes["old"]; ok || len(p.codes) != 2 {
		t.Errorf("codes = %v, want the live one and the new one", p.codes)
	}
	if _, ok := p.tokens["live"]; !ok || len(p.tokens) != 1 {
		t.Errorf("tokens = %v, want only the live one", p.tokens)
	}
}
