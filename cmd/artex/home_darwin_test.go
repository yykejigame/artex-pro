//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsolateHome(t *testing.T) {
	real, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.Setenv("HOME", real)
		os.Unsetenv("ARTEX_REAL_HOME")
		os.Unsetenv("XDG_CACHE_HOME")
		os.Unsetenv("CFFIXED_USER_HOME")
	})

	want := filepath.Join(t.TempDir(), "home")
	isolateHome(want)

	if got := os.Getenv("ARTEX_REAL_HOME"); got != real {
		t.Fatalf("ARTEX_REAL_HOME = %q, want the original home %q", got, real)
	}
	if got := os.Getenv("HOME"); got != want {
		t.Fatalf("HOME = %q, want %q", got, want)
	}
	if fi, err := os.Stat(want); err != nil || !fi.IsDir() {
		t.Fatalf("isolated home not created: err=%v", err)
	}
	if got := os.Getenv("XDG_CACHE_HOME"); got != filepath.Join(want, ".cache") {
		t.Fatalf("XDG_CACHE_HOME = %q", got)
	}
	// Chrome resolves NSHomeDirectory from CoreFoundation, which ignores HOME.
	if got := os.Getenv("CFFIXED_USER_HOME"); got != want {
		t.Fatalf("CFFIXED_USER_HOME = %q, want %q", got, want)
	}
	// The TCC-protected folders must exist inside the isolated home so nothing
	// falls back to the real ones.
	for _, d := range protectedHomeDirs {
		if fi, err := os.Stat(filepath.Join(want, d)); err != nil || !fi.IsDir() {
			t.Fatalf("protected dir %q not created: err=%v", d, err)
		}
	}
	// Non-protected shared folders stay reachable through a link to the real home.
	if _, err := os.Lstat(filepath.Join(real, "Workspace")); err == nil {
		target, err := os.Readlink(filepath.Join(want, "Workspace"))
		if err != nil || target != filepath.Join(real, "Workspace") {
			t.Fatalf("Workspace link = %q, err=%v", target, err)
		}
	}
}
