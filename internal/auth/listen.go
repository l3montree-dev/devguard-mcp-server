package auth

import (
	"net"
	"strings"
)

// ListenAllowsEnvPATFallback reports whether a listen address is loopback-only.
// Non-loopback / wildcard binds must not fall back to process env PAT.
func ListenAllowsEnvPATFallback(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// Forms like ":8080" bind all interfaces.
		if strings.HasPrefix(addr, ":") {
			return false
		}
		host = addr
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" || host == "*" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
