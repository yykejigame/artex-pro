//go:build !darwin

package main

// isolateHome is a no-op off darwin: the container image has no TCC, and the
// executor drop already points HOME at its own home.
func isolateHome(string) {}
