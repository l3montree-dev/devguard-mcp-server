package auth

import (
	"net/http"
	"testing"
)

func TestPATFromRequest(t *testing.T) {
	t.Parallel()

	req := func(h http.Header) *http.Request {
		return &http.Request{Header: h}
	}

	if got := PATFromRequest(nil); got != "" {
		t.Fatalf("nil request: got %q", got)
	}
	if got := PATFromRequest(req(nil)); got != "" {
		t.Fatalf("empty headers: got %q", got)
	}

	h := http.Header{}
	h.Set("Authorization", "Bearer secret-token")
	if got := PATFromRequest(req(h)); got != "secret-token" {
		t.Fatalf("bearer: got %q", got)
	}

	h = http.Header{}
	h.Set("Authorization", "bearer   spaced  ")
	if got := PATFromRequest(req(h)); got != "spaced" {
		t.Fatalf("bearer case/space: got %q", got)
	}

	h = http.Header{}
	h.Set(HeaderDevGuardPAT, "hdr-pat")
	if got := PATFromRequest(req(h)); got != "hdr-pat" {
		t.Fatalf("x-devguard-pat: got %q", got)
	}

	h = http.Header{}
	h.Set("Authorization", "Bearer from-auth")
	h.Set(HeaderDevGuardPAT, "from-hdr")
	if got := PATFromRequest(req(h)); got != "from-auth" {
		t.Fatalf("bearer preferred: got %q", got)
	}
}

func TestResolvePAT(t *testing.T) {
	t.Parallel()

	req := &http.Request{Header: http.Header{}}
	if got := ResolvePAT(req, "env-pat"); got != "env-pat" {
		t.Fatalf("fallback: got %q", got)
	}
	req.Header.Set("Authorization", "Bearer hdr")
	if got := ResolvePAT(req, "env-pat"); got != "hdr" {
		t.Fatalf("header wins: got %q", got)
	}
}
