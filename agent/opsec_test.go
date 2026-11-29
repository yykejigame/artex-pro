package agent

import (
	"strings"
	"testing"

)

func TestOpsecSpecIsCodeOwned(t *testing.T) {
	got := workerSystem("", "", "/data", "/data/i1")
	if !strings.Contains(got, "nothing that names this console may land on the target") {
		t.Fatalf("worker system prompt missing OPSEC tail:\n%s", got)
	}
	if strings.Contains(strings.ToLower(got), "artex") {
		t.Fatal("OPSEC tail must not teach the model the product name")
	}
}

func TestDefaultTargetUAHasNoProductName(t *testing.T) {
	ua := strings.ToLower(browserUA)
	for _, n := range []string{"artex", "autumn-27", "hinln", "baarai"} {
		if strings.Contains(ua, n) {
			t.Fatalf("target UA contains %q: %s", n, browserUA)
		}
	}
}

func TestProxyEnvAlwaysSetsBrowserUA(t *testing.T) {
	for _, env := range [][]string{withBROWSERUA(proxyEnv("", "")), withBROWSERUA(proxyEnv("http://127.0.0.1:18788", ""))} {
		found := false
		want := "BROWSER_UA=" + browserUA
		for _, e := range env {
			if e == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing BROWSER_UA in %v", env)
		}
	}
}
