package auth

import "testing"

func TestListenAllowsEnvPATFallback(t *testing.T) {
	t.Parallel()
	cases := map[string]bool{
		"127.0.0.1:8080": true,
		"localhost:8080": true,
		"[::1]:8080":     true,
		":8080":          false,
		"0.0.0.0:8080":   false,
		"[::]:8080":      false,
		"192.168.1.2:9":  false,
		"":               false,
	}
	for addr, want := range cases {
		if got := ListenAllowsEnvPATFallback(addr); got != want {
			t.Fatalf("%q: got %v want %v", addr, got, want)
		}
	}
}
