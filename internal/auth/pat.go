package auth

import (
	"net/http"
	"strings"
)

const (
	// HeaderDevGuardPAT is an explicit DevGuard PAT header clients may send.
	HeaderDevGuardPAT = "X-Devguard-Pat"
)

// PATFromRequest returns a DevGuard PAT from the request, preferring
// Authorization: Bearer <token>, then X-Devguard-Pat.
func PATFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		const prefix = "Bearer "
		if len(auth) > len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix) {
			if tok := strings.TrimSpace(auth[len(prefix):]); tok != "" {
				return tok
			}
		}
	}
	if tok := strings.TrimSpace(r.Header.Get(HeaderDevGuardPAT)); tok != "" {
		return tok
	}
	return ""
}

// ResolvePAT returns the request header PAT if present, otherwise fallback
// (typically DEVGUARD_PAT from the environment).
func ResolvePAT(r *http.Request, fallback string) string {
	if tok := PATFromRequest(r); tok != "" {
		return tok
	}
	return strings.TrimSpace(fallback)
}
