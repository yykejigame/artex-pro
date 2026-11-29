package agent

import "testing"

func TestNormalizeProbeURL(t *testing.T) {
	tests := []struct{ in, want string }{
		{"example.com", "https://example.com"},
		{"https://a.edu.cn/", "https://a.edu.cn/"},
		{"  ", ""},
		{"ftp://x.com", "ftp://x.com"},
	}
	for _, tc := range tests {
		got := normalizeProbeURL(tc.in)
		if got != tc.want {
			t.Fatalf("normalizeProbeURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCollectProbeURLsDedup(t *testing.T) {
	in := siteProbeInput{
		URLs: []string{"https://a.com", "a.com"},
		Sites: []struct {
			URL  string `json:"url"`
			Name string `json:"name,omitempty"`
		}{{URL: "https://a.com", Name: "A"}},
	}
	got := collectProbeURLs(in)
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
}