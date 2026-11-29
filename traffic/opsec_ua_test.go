package traffic

import (
	"net/http"
	"strings"
	"testing"

)

func TestSanitizeOutboundUA(t *testing.T) {
	cases := []string{"ARTEX-SiteProbe/1.0", "norma/0.4", "Go-http-client/1.1", "python-requests/2.32"}
	for _, in := range cases {
		h := http.Header{}
		h.Set("User-Agent", in)
		sanitizeOutboundUA(h)
		if got := h.Get("User-Agent"); got != blandBrowserUA {
			t.Errorf("in %q -> %q, want bland browser UA", in, got)
		}
	}
	empty := http.Header{}
	sanitizeOutboundUA(empty)
	if empty.Get("User-Agent") != "" {
		t.Fatalf("empty UA should stay empty so recorded traffic is unchanged, got %q", empty.Get("User-Agent"))
	}
	keep := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
	h := http.Header{"User-Agent": []string{keep}}
	sanitizeOutboundUA(h)
	if h.Get("User-Agent") != keep {
		t.Fatalf("browser UA was rewritten")
	}
	if strings.Contains(strings.ToLower(blandBrowserUA), "artex") {
		t.Fatal("default UA names the console")
	}
}
