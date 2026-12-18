package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// On macOS the cards are diskutil's: it lists the disks and says what each is, and unmounts
// and ejects them. A disk is opened for writing by authopen (macOS's own, in /usr/libexec),
// which asks for an administrator's password in the system's dialog and passes the opened
// disk back over a socket; k15-studio is never root. Both come with macOS.

const (
	diskutil = "/usr/sbin/diskutil"
	authopen = "/usr/libexec/authopen"
)

// cardID: a card's id, as the page sends it back: its whole disk's device
var cardID = cardIDMac

func diskutilPlist(ctx context.Context, args ...string) (pl, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var errb bytes.Buffer
	cmd := exec.CommandContext(ctx, diskutil, args...)
	cmd.Stderr = &errb
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("diskutil %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	v, err := parsePlist(bytes.NewReader(out))
	if err != nil {
		return nil, fmt.Errorf("diskutil %s: %w", strings.Join(args, " "), err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("diskutil %s: not a dict", strings.Join(args, " "))
	}
	return pl(m), nil
}

func listCards(ctx context.Context) ([]Card, error) {
	if _, err := os.Stat(diskutil); err != nil {
		return nil, noCards("diskutil is not where macOS keeps it (" + diskutil + "): save the image as a file instead.")
	}
	list, err := diskutilPlist(ctx, "list", "-plist", "physical")
	if err != nil {
		return nil, err
	}
	var cards []Card
	for _, d := range list.list("AllDisksAndPartitions") {
		disk, _ := d.(map[string]any)
		id := pl(disk).str("DeviceIdentifier")
		if id == "" {
			continue
		}
		info, err := diskutilPlist(ctx, "info", "-plist", id)
		if err != nil {
			continue
		}
		if c, ok := darwinCard(info, pl(disk)); ok {
			cards = append(cards, c)
		}
	}
	sort.Slice(cards, func(i, j int) bool { return cards[i].Device < cards[j].Device })
	return cards, nil
}

func writeCard(ctx context.Context, want Card, image string, log func(string)) error {
	img, err := os.Open(image)
	if err != nil {
		return err
	}
	defer img.Close()
	fi, err := img.Stat()
	if err != nil {
		return err
	}
	size := fi.Size()
	cards, err := listCards(ctx)
	if err != nil {
		return err
	}
	var card *Card
	for _, c := range cards {
		if c.ID == want.ID && c.Key == want.Key {
			card = &c
		}
	}
	switch {
	case card == nil:
		return errors.New("the card is not the one chosen any more (or it was taken out): choose it again")
	case card.Locked:
		return errors.New("the card is locked: slide the little switch on its side up, away from LOCK, and put it in again")
	case size > card.Size:
		return fmt.Errorf("the card is %s, and the image needs %s: a larger card", gb(card.Size), gb(size))
	}

	log("Unmounting what is mounted from " + card.Device)
	if out, err := exec.CommandContext(ctx, diskutil, "unmountDisk", card.Device).CombinedOutput(); err != nil {
		return fmt.Errorf("could not unmount the card: %s. Close what has a file on it open (and Finder's window of it), and try again", strings.TrimSpace(string(out)))
	}

	// the raw device (rdisk): no cache, so what is read back is what the card has
	raw := strings.Replace(card.Device, "/dev/disk", "/dev/rdisk", 1)
	log("Opening " + raw + " for writing: macOS asks for an administrator's password.")
	dev, err := authOpen(ctx, raw)
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := copyTo(ctx, dev, img, size, log); err != nil {
		return err
	}
	if tail := int64(1 << 20); card.Size >= size+tail {
		if _, err := dev.WriteAt(make([]byte, tail), (card.Size-tail)&^511); err != nil {
			return fmt.Errorf("writing the end of the card: %w", err)
		}
	}
	log("Making sure it is all on the card…")
	if err := dev.Sync(); err != nil {
		return fmt.Errorf("writing to the card: %w", err)
	}
	log(fmt.Sprintf("Written: %d MiB.", size>>20))
	if err := compareCard(ctx, dev, img, size, log); err != nil {
		return err
	}
	dev.Close()
	if out, err := exec.CommandContext(ctx, diskutil, "eject", card.Device).CombinedOutput(); err != nil {
		log("(The card could not be ejected: " + strings.TrimSpace(string(out)) + ". Eject it in Finder before you take it out.)")
		return nil
	}
	log("The card is ready, and ejected: you can take it out.")
	return nil
}

// authOpen: the device, opened for reading and writing by authopen, which asks for the
// password and passes the open file back over its standard output, a socket (-stdoutpipe)
func authOpen(ctx context.Context, path string) (*os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	ours := os.NewFile(uintptr(fds[0]), "authopen")
	defer ours.Close()
	theirs := os.NewFile(uintptr(fds[1]), "authopen-stdout")
	var errb bytes.Buffer
	cmd := exec.CommandContext(ctx, authopen, "-stdoutpipe", "-o", strconv.Itoa(syscall.O_RDWR), path)
	cmd.Stdout = theirs
	cmd.Stderr = &errb
	if err := cmd.Start(); err != nil {
		theirs.Close()
		return nil, fmt.Errorf("could not start authopen: %w", err)
	}
	theirs.Close()
	buf := make([]byte, 64)
	oob := make([]byte, syscall.CmsgSpace(4))
	_, oobn, _, _, rerr := syscall.Recvmsg(fds[0], buf, oob, 0)
	werr := cmd.Wait()
	var fd = -1
	if rerr == nil && oobn > 0 {
		if msgs, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil && len(msgs) > 0 {
			if got, err := syscall.ParseUnixRights(&msgs[0]); err == nil && len(got) > 0 {
				fd = got[0]
			}
		}
	}
	if fd < 0 {
		why := strings.TrimSpace(errb.String())
		if werr != nil && why == "" {
			return nil, errors.New("the password was not given, so the card was not written")
		}
		return nil, fmt.Errorf("could not open the card for writing: %s", orDefault(why, fmt.Sprint(werr)))
	}
	return os.NewFile(uintptr(fd), path), nil
}
