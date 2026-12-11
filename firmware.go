package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// The Raspberry Pi 4's firmware, from github.com/raspberrypi/firmware at one commit (the
// release 1.20260915), each file checked by its size and git's hash of it, which that
// repository's tree lists: a file that differs in a byte is refused.
const (
	fwRelease = "1.20260915"
	fwCommit  = "6f0881cba8bea8ec24956a5718714730e9936ec5"
	fwURL     = "https://raw.githubusercontent.com/raspberrypi/firmware/" + fwCommit + "/boot/"
)

var fwFiles = []struct {
	name string
	size int64
	blob string // git's hash: sha1("blob <size>\0" + the bytes)
}{
	{"start4.elf", 2298912, "1e3ba12c3888515dda749407c97e03fef4ec3d51"},
	{"fixup4.dat", 5510, "073435cb6e0431d951ca53039665d3dcae343e34"},
	{"bcm2711-rpi-4-b.dtb", 56407, "d94de11502c4e6137c36d41667501c98b6a24047"},
}

func gitBlob(b []byte) string {
	h := sha1.New()
	h.Write([]byte("blob " + strconv.Itoa(len(b)) + "\x00"))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func (st *Studio) firmwareDir() string {
	return filepath.Join(st.data, "firmware", "rpi4-"+fwRelease)
}

// firmwareReady: the files are here already
func (st *Studio) firmwareReady() bool {
	for _, f := range fwFiles {
		fi, err := os.Stat(filepath.Join(st.firmwareDir(), f.name))
		if err != nil || fi.Size() != f.size {
			return false
		}
	}
	return true
}

// downloadFirmware gets what is not here yet, checks every file, and keeps it for next time.
// (ctx: stopped with the job)
func (st *Studio) downloadFirmware(ctx context.Context, log func(string)) (map[string][]byte, error) {
	dir := st.firmwareDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	client := &http.Client{Timeout: 3 * time.Minute}
	for _, f := range fwFiles {
		path := filepath.Join(dir, f.name)
		if b, err := os.ReadFile(path); err == nil && int64(len(b)) == f.size && gitBlob(b) == f.blob {
			log(f.name + ": here already, as release " + fwRelease + " has it")
			out[f.name] = b
			continue
		}
		log("downloading " + fwURL + f.name)
		req, err := http.NewRequestWithContext(ctx, "GET", fwURL+f.name, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, f.size+1))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: %s", f.name, resp.Status)
		}
		if int64(len(b)) != f.size || gitBlob(b) != f.blob {
			return nil, fmt.Errorf("%s is not the file release %s has (%d bytes, git hash %s): not used", f.name, fwRelease, len(b), gitBlob(b))
		}
		if err := os.WriteFile(path+".part", b, 0o600); err != nil {
			return nil, err
		}
		if err := os.Rename(path+".part", path); err != nil {
			return nil, err
		}
		log(fmt.Sprintf("%s: %d bytes, git hash %s, as release %s has it", f.name, len(b), f.blob, fwRelease))
		out[f.name] = b
	}
	return out, nil
}

func missingFirmware(dir string) []string {
	var m []string
	for _, f := range fwFiles {
		if !isFile(filepath.Join(dir, f.name)) {
			m = append(m, f.name)
		}
	}
	return m
}

// readFirmware takes the files from a folder of the user's: whatever version they are, as
// long as each is the kind of file it should be.
func readFirmware(dir string, log func(string)) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, f := range fwFiles {
		b, err := os.ReadFile(filepath.Join(dir, f.name))
		if err != nil {
			return nil, err
		}
		switch {
		case f.name == "start4.elf" && !bytes.HasPrefix(b, []byte("\x7fELF")):
			return nil, fmt.Errorf("%s is not an ELF file", f.name)
		case f.name == "bcm2711-rpi-4-b.dtb" && !bytes.HasPrefix(b, []byte{0xd0, 0x0d, 0xfe, 0xed}):
			return nil, fmt.Errorf("%s is not a device tree", f.name)
		case len(b) == 0 || len(b) > 16<<20:
			return nil, fmt.Errorf("%s: %d bytes?", f.name, len(b))
		}
		note := "not release " + fwRelease + "'s: used as it is"
		if gitBlob(b) == f.blob {
			note = "as release " + fwRelease + " has it"
		}
		log(fmt.Sprintf("%s: %d bytes, %s", f.name, len(b), note))
		out[f.name] = b
	}
	return out, nil
}
