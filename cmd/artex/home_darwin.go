//go:build darwin

package main

import (
	"log"
	"os"
	"path/filepath"
)

// protectedHomeDirs are the operator-home folders macOS guards with TCC. They
// are created empty inside the isolated home: anything that resolves them
// (Chromium's download dir, a file input's start folder, `~/Documents` in a
// task script) then lands outside the real ones and never trips a prompt.
var protectedHomeDirs = []string{
	"Documents", "Desktop", "Downloads", "Pictures", "Music", "Movies",
	"Public", "Templates", "Library", filepath.Join("Library", "Caches"),
}

// sharedHomeDirs are operator-home folders that are NOT TCC-protected and that
// tooling expects to find: workspaces, package/tool caches, agent configs.
// Linking them back (rather than copying) keeps credentials, Go/npm caches and
// the task tree usable without ever reaching a guarded folder.
var sharedHomeDirs = []string{
	"Workspace", "Projects", "go", ".cache", ".local", ".npm", ".nvm", ".bun",
	".cargo", ".rustup", ".agents", ".claude", ".codex", ".zcode", ".cursor",
	".ssh", ".config", ".gitconfig",
}

// isolateHome makes an arbitrary directory the home of the process tree, so the
// only place the program ever resolves user folders is that single directory.
// Pointed at a path outside Desktop/Documents/Downloads (the default is
// <data>/home), macOS has nothing to authorise: no TCC prompt, on any launch,
// with any browser.
//
// Three variables are needed, each covering a different resolver:
//   - HOME           → shells, Python's expanduser, Go's os.UserHomeDir
//   - CFFIXED_USER_HOME → AppKit/CoreFoundation NSHomeDirectory, which Chromium
//     uses and which ignores HOME
//   - XDG_CACHE_HOME → keeps caches in the same tree
//
// The operator's real home is preserved in ARTEX_REAL_HOME; only look-ups that
// must stay there use it (Playwright's ms-playwright cache, see findChromium).
// That home is not TCC-protected, so it cannot reintroduce a prompt.
func isolateHome(home string) {
	real, err := os.UserHomeDir()
	if err != nil {
		log.Printf("[config] isolated home: no user home (%v); keeping env as is", err)
		return
	}
	abs, err := filepath.Abs(home)
	if err != nil {
		abs = home
	}
	for _, d := range protectedHomeDirs {
		if err := os.MkdirAll(filepath.Join(abs, d), 0o700); err != nil {
			log.Printf("[config] isolated home %q: %v; keeping %s", abs, d, real)
			return
		}
	}

	os.Setenv("ARTEX_REAL_HOME", real)
	os.Setenv("HOME", abs)
	os.Setenv("XDG_CACHE_HOME", filepath.Join(abs, ".cache"))
	os.Setenv("CFFIXED_USER_HOME", abs)
	log.Printf("[config] isolated home %s (real %s)", abs, real)

	for _, name := range sharedHomeDirs {
		src := filepath.Join(real, name)
		dst := filepath.Join(abs, name)
		if _, err := os.Lstat(src); err != nil {
			_ = os.MkdirAll(dst, 0o700) // the operator does not have it
			continue
		}
		if _, err := os.Lstat(dst); err == nil {
			continue
		}
		if err := os.Symlink(src, dst); err != nil {
			log.Printf("[config] isolated home: link %s: %v", name, err)
		}
	}
}
