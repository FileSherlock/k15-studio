//go:build !linux && !darwin && !windows

package main

import "context"

// Elsewhere than on Linux a card is not written from here yet (macOS and Windows each need
// a way of their own to a raw disk, as an administrator): the image is saved as a file.

func listCards(ctx context.Context) ([]Card, error) {
	return nil, noCards("On this system k15-studio cannot write the card itself yet: save the image, and write it with Raspberry Pi Imager.")
}

func writeCard(ctx context.Context, want Card, image string, log func(string)) error {
	_, err := listCards(ctx)
	return err
}
