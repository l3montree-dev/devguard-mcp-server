package api

import (
	"strings"
	"testing"
)

func TestWithPageParams(t *testing.T) {
	got, err := withPageParams("/orgs/x/projects/y/assets/z/refs/main/dependency-vulns?flat=true", 2, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"flat=true", "page=2", "pageSize=100"} {
		if !strings.Contains(got, p) {
			t.Fatalf("expected %q in %q", p, got)
		}
	}

	got2, err := withPageParams("/path/only", 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got2, "page=1") || !strings.Contains(got2, "pageSize=50") {
		t.Fatalf("unexpected %q", got2)
	}
}
