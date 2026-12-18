package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unsafe"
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

// copyTo: the image onto the card, saying how far it is every tenth. Each 8 MiB is synced
// before the next, so that what is said is what the card has, not the system's cache.
func copyTo(ctx context.Context, dev card, img io.ReaderAt, size int64, log func(string)) error {
	buf := aligned(8 << 20)
	var done int64
	next := size / 10
	for done < size {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n, err := img.ReadAt(buf[:min(int64(len(buf)), size-done)], done)
		if n == 0 && err != nil {
			return err
		}
		if _, err := dev.WriteAt(buf[:n], done); err != nil {
			return fmt.Errorf("writing to the card at %d MiB: %w", done>>20, err)
		}
		if err := dev.Sync(); err != nil {
			return fmt.Errorf("writing to the card at %d MiB: %w", done>>20, err)
		}
		done += int64(n)
		if done >= next && done < size {
			log(fmt.Sprintf("Writing… %d%% (%d of %d MiB)", done*100/size, done>>20, size>>20))
			for next <= done {
				next += size / 10
			}
		}
	}
	return nil
}

// compareCard: what the card holds is the image (dev reads past the system's cache: O_DIRECT,
// a raw device, or no buffering)
func compareCard(ctx context.Context, dev io.ReaderAt, img io.ReaderAt, size int64, log func(string)) error {
	log("Checking what is on the card…")
	const chunk = 4 << 20
	got := aligned(chunk)
	want := make([]byte, chunk)
	for off := int64(0); off < size; off += chunk {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n := int(min(chunk, size-off))
		if _, err := io.ReadFull(io.NewSectionReader(img, off, int64(n)), want[:n]); err != nil {
			return err
		}
		if _, err := io.ReadFull(io.NewSectionReader(dev, off, int64(n)), got[:n]); err != nil {
			return fmt.Errorf("reading the card back at %d MiB: %w", off>>20, err)
		}
		if !bytes.Equal(got[:n], want[:n]) {
			return fmt.Errorf("the card does not hold what was written to it (at %d MiB): it may be worn out, or not as large as it says. Try another card", off>>20)
		}
	}
	log("Checked: the card holds the image.")
	return nil
}

// card: what is written to: the card, opened
type card interface {
	io.WriterAt
	Sync() error
}

// aligned: a buffer that starts on a 4 KiB boundary, as O_DIRECT and unbuffered writes want
func aligned(n int) []byte {
	b := make([]byte, n+4096)
	off := int(-uintptr(unsafe.Pointer(&b[0])) & 4095)
	return b[off : off+n]
}
