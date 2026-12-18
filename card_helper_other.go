//go:build !windows

package main

// cardHelper: on Windows, this program started elevated to write a card (card_windows.go).
// Elsewhere the system's own service or tool asks for the password, and there is no such
// second start.
func cardHelper() bool { return false }
