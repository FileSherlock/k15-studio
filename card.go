package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// The Pi's card is written from here: the page lists the cards (and USB sticks) in this
// machine, the one picked is asked about once more, and the job writes the image onto it.
// On Linux UDisks does it, which asks for the password itself (card_linux.go); elsewhere
// there is no such list yet, and the image is saved as a file for Raspberry Pi Imager.

// A Card is a removable disk with a medium in it.
type Card struct {
	ID     string   `json:"id"`     // which one, as the system names it (UDisks: the block device's object)
	Device string   `json:"device"` // /dev/sdc
	Name   string   `json:"name"`   // "Generic STORAGE DEVICE", as the reader or stick calls itself
	Size   int64    `json:"size"`
	Bus    string   `json:"bus,omitempty"`    // usb, sdio
	Locked bool     `json:"locked,omitempty"` // read only: an SD card's lock switch
	Parts  []string `json:"parts"`            // what is on it now, for the question before
	Key    string   `json:"key"`              // the drive's own id and the size: a card swapped for another in the same reader is not it
}

// noCards: cards cannot be written from here, and why
type noCards string

func (e noCards) Error() string { return string(e) }

var cardID = regexp.MustCompile(`^/org/freedesktop/UDisks2/block_devices/[A-Za-z0-9_]+$`)

// apiCards: {cards: [...]}, or {cards: [], none: why} where they cannot be written from here
func (st *Studio) apiCards(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	cards, err := listCards(ctx)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"cards": []Card{}, "none": cardsWhy(err)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cards": cards})
}

func cardsWhy(err error) string {
	var nc noCards
	if errors.As(err, &nc) {
		return string(nc)
	}
	return "k15-studio cannot list the cards in this machine: " + err.Error()
}

// findCard: the card of that id, as it is now
func findCard(ctx context.Context, id, key string) (Card, error) {
	cards, err := listCards(ctx)
	if err != nil {
		return Card{}, errors.New(cardsWhy(err))
	}
	for _, c := range cards {
		if c.ID == id && c.Key == key {
			return c, nil
		}
	}
	return Card{}, errors.New("That card is not in this machine any more: put it in, or choose another.")
}

// cardWords: a card, as the page names it: "Generic STORAGE DEVICE, 7.8 GB (/dev/sdc)"
func cardWords(c Card) string {
	return fmt.Sprintf("%s, %s (%s)", c.Name, gb(c.Size), c.Device)
}

// gb: a size as a card's maker says it (1 GB is 10^9 bytes)
func gb(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%d MB", n/1e6)
	}
	return fmt.Sprintf("%d bytes", n)
}

// cardQuestion: what is said before a card is written over
func cardQuestion(c Card) []string {
	if len(c.Parts) == 0 {
		return []string{"Nothing on it is known to this machine: an empty card, or one it cannot read."}
	}
	return []string{"On it now: " + strings.Join(c.Parts, "; ") + "."}
}
