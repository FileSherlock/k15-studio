package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows the cards are its physical drives (\\.\PhysicalDriveN): what each is, and its
// size, Windows says to anybody; which volumes (drive letters) are on it, too. Writing one
// takes an administrator: the program starts itself again, elevated, which brings up
// Windows' own question (UAC), and that copy of it writes the card and checks it, and says
// how far it is in a file that this one reads. Nothing else is run.

var cardID = cardIDWin

const (
	ioctlStorageQueryProperty     = 0x2D1400
	ioctlDiskGetDriveGeometryEx   = 0x700A0
	ioctlDiskIsWritable           = 0x70024
	ioctlDiskDeleteDriveLayout    = 0x7C100
	ioctlDiskUpdateProperties     = 0x70140
	ioctlVolumeGetVolumeDiskExtns = 0x560000
	fsctlLockVolume               = 0x90018
	fsctlDismountVolume           = 0x90020
)

func openDevice(path string, access uint32, flags uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, flags, 0)
}

func ioctl(h windows.Handle, code uint32, in []byte, out []byte) (int, error) {
	var n uint32
	var ip, op *byte
	if len(in) > 0 {
		ip = &in[0]
	}
	if len(out) > 0 {
		op = &out[0]
	}
	err := windows.DeviceIoControl(h, code, ip, uint32(len(in)), op, uint32(len(out)), &n, nil)
	return int(n), err
}

// volumesOn: the drive letters each disk has a volume on, and the volume's size there
func volumesOn() map[uint32][]winVolume {
	out := map[uint32][]winVolume{}
	mask, _ := windows.GetLogicalDrives()
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		letter := string(rune('A' + i))
		h, err := openDevice(`\\.\`+letter+":", 0, 0)
		if err != nil {
			continue
		}
		buf := make([]byte, 8+24*16)
		n, err := ioctl(h, ioctlVolumeGetVolumeDiskExtns, nil, buf)
		windows.CloseHandle(h)
		if err != nil {
			continue
		}
		for disk, size := range volumeExtents(buf[:n]) {
			out[disk] = append(out[disk], winVolume{letter: letter, size: size})
		}
	}
	return out
}

type winVolume struct {
	letter string
	size   int64
}

// systemDisks: the disks Windows itself is on (its drive, C: mostly)
func systemDisks(vols map[uint32][]winVolume) map[uint32]bool {
	sys := strings.ToUpper(strings.TrimSuffix(os.Getenv("SystemDrive"), ":"))
	if sys == "" {
		sys = "C"
	}
	out := map[uint32]bool{}
	for disk, vs := range vols {
		for _, v := range vs {
			if v.letter == sys {
				out[disk] = true
			}
		}
	}
	return out
}

func volumeWords(v winVolume) string {
	bits := []string{v.letter + ":"}
	root, _ := windows.UTF16PtrFromString(v.letter + `:\`)
	label := make([]uint16, 261)
	fs := make([]uint16, 261)
	if windows.GetVolumeInformation(root, &label[0], uint32(len(label)), nil, nil, nil, &fs[0], uint32(len(fs))) == nil {
		if l := windows.UTF16ToString(label); l != "" {
			bits = append(bits, l)
		}
		if f := windows.UTF16ToString(fs); f != "" {
			bits = append(bits, f)
		}
	}
	return strings.Join(append(bits, gb(v.size)), ", ")
}

func listCards(ctx context.Context) ([]Card, error) {
	vols := volumesOn()
	sys := systemDisks(vols)
	var cards []Card
	for n := uint32(0); n < 64; n++ {
		path := `\\.\PhysicalDrive` + strconv.Itoa(int(n))
		h, err := openDevice(path, 0, 0)
		if err != nil {
			continue
		}
		c, ok := winCard(h, n, path, vols[n])
		windows.CloseHandle(h)
		if ok && !sys[n] {
			cards = append(cards, c)
		}
	}
	sort.Slice(cards, func(i, j int) bool { return cards[i].ID < cards[j].ID })
	return cards, nil
}

func winCard(h windows.Handle, n uint32, path string, vols []winVolume) (Card, bool) {
	q := make([]byte, 12) // STORAGE_PROPERTY_QUERY: StorageDeviceProperty, PropertyStandardQuery
	buf := make([]byte, 1024)
	k, err := ioctl(h, ioctlStorageQueryProperty, q, buf)
	if err != nil {
		return Card{}, false
	}
	d, err := parseStorageDescriptor(buf[:k])
	if err != nil || !d.isCardBus() {
		return Card{}, false
	}
	geo := make([]byte, 256)
	if _, err := ioctl(h, ioctlDiskGetDriveGeometryEx, nil, geo); err != nil { // (a reader with no card)
		return Card{}, false
	}
	size := int64(*(*uint64)(unsafe.Pointer(&geo[24])))
	if size == 0 {
		return Card{}, false
	}
	_, werr := ioctl(h, ioctlDiskIsWritable, nil, nil)
	name := strings.TrimSpace(d.vendor + " " + d.product)
	if name == "" {
		name = "Card"
	}
	c := Card{ID: path, Device: fmt.Sprintf("Disk %d", n), Name: name, Size: size, Bus: d.busName(),
		Locked: errors.Is(werr, windows.ERROR_WRITE_PROTECT),
		Key:    fmt.Sprintf("%s:%s:%s:%d", d.vendor, d.product, d.serial, size), Parts: []string{}}
	for _, v := range vols {
		c.Parts = append(c.Parts, volumeWords(v))
	}
	sort.Strings(c.Parts)
	return c, true
}

// ---- writing: by this program, elevated --------------------------------------------------

// what the elevated copy is asked to do, in a file beside the image
type cardJob struct {
	Image string `json:"image"`
	ID    string `json:"id"`
	Key   string `json:"key"`
	Log   string `json:"log"`  // what it says, a line at a time; its last: "ok", or "!! why"
	Stop  string `json:"stop"` // made when the job is stopped
}

func writeCard(ctx context.Context, want Card, image string, log func(string)) error {
	if windows.GetCurrentProcessToken().IsElevated() { // (started as an administrator)
		return writeCardHere(ctx, want, image, log)
	}
	dir := filepath.Dir(image)
	job := cardJob{Image: image, ID: want.ID, Key: want.Key,
		Log: filepath.Join(dir, "card-write.log"), Stop: filepath.Join(dir, "card-write.stop")}
	os.Remove(job.Stop)
	if err := os.WriteFile(job.Log, nil, 0o600); err != nil {
		return err
	}
	req := filepath.Join(dir, "card-write.json")
	b, _ := json.Marshal(job)
	if err := os.WriteFile(req, b, 0o600); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	log("Windows asks whether k15-studio may make changes: it needs an administrator to write the card.")
	proc, err := runElevated(exe, `-write-card "`+req+`"`)
	if err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return errors.New("Windows' question was answered No, so the card was not written")
		}
		return fmt.Errorf("could not start k15-studio as an administrator: %w", err)
	}
	defer windows.CloseHandle(proc)

	// what it says, as it says it, until it ends
	f, err := os.Open(job.Log)
	if err != nil {
		return err
	}
	defer f.Close()
	var rest, last string
	read := func() {
		b, _ := io.ReadAll(f)
		rest += string(b)
		for {
			line, more, ok := strings.Cut(rest, "\n")
			if !ok {
				break
			}
			rest = more
			last = strings.TrimRight(line, "\r")
			if last != "ok" && !strings.HasPrefix(last, "!! ") {
				log(last)
			}
		}
	}
	stopped := false
	for {
		ev, _ := windows.WaitForSingleObject(proc, 300)
		read()
		if ev == windows.WAIT_OBJECT_0 {
			break
		}
		if ctx.Err() != nil && !stopped {
			os.WriteFile(job.Stop, nil, 0o600)
			stopped = true
		}
	}
	read()
	os.Remove(req)
	os.Remove(job.Stop)
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case last == "ok":
		return nil
	case strings.HasPrefix(last, "!! "):
		return errors.New(strings.TrimPrefix(last, "!! "))
	}
	var code uint32
	windows.GetExitCodeProcess(proc, &code)
	return fmt.Errorf("k15-studio, as an administrator, ended without saying why (exit code %d)", code)
}

// SHELLEXECUTEINFOW
type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         windows.Handle
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     windows.Handle
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    windows.Handle
	dwHotKey     uint32
	hIcon        windows.Handle
	hProcess     windows.Handle
}

var shellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

// runElevated: exe, started by Windows as an administrator ("runas": its question first),
// hidden; its process, to wait for
func runElevated(exe, args string) (windows.Handle, error) {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(args)
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	info := shellExecuteInfo{fMask: 0x40 | 0x100 | 0x400, // NOCLOSEPROCESS, NOASYNC, FLAG_NO_UI
		lpVerb: verb, lpFile: file, lpParameters: params, lpDirectory: dir, nShow: windows.SW_HIDE}
	info.cbSize = uint32(unsafe.Sizeof(info))
	if r, _, err := shellExecuteEx.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		return 0, err
	}
	if info.hProcess == 0 {
		return 0, errors.New("no process")
	}
	return info.hProcess, nil
}

// cardHelper: this program, started elevated to write a card (-write-card FILE): it does,
// says how far it is in the job's log, and ends
func cardHelper() bool {
	if len(os.Args) != 3 || os.Args[1] != "-write-card" {
		return false
	}
	b, err := os.ReadFile(os.Args[2])
	var job cardJob
	if err == nil {
		err = json.Unmarshal(b, &job)
	}
	if err != nil {
		os.Exit(2)
	}
	out, err := os.OpenFile(job.Log, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		os.Exit(3)
	}
	say := func(s string) { fmt.Fprintln(out, s) }
	ctx, cancel := context.WithCancel(context.Background())
	go func() { // (stopped: the file that says so)
		for range time.Tick(300 * time.Millisecond) {
			if _, err := os.Stat(job.Stop); err == nil {
				cancel()
				return
			}
		}
	}()
	cards, err := listCards(ctx)
	var want *Card
	for _, c := range cards {
		if c.ID == job.ID && c.Key == job.Key {
			want = &c
		}
	}
	if err == nil && want == nil {
		err = errors.New("the card is not the one chosen any more (or it was taken out): choose it again")
	}
	if err == nil {
		err = writeCardHere(ctx, *want, job.Image, say)
	}
	if err != nil {
		say("!! " + err.Error())
		out.Close()
		os.Exit(1)
	}
	say("ok")
	out.Close()
	os.Exit(0)
	return true
}

// writeCardHere: the card written, as an administrator: its volumes locked and dismounted,
// its partitions forgotten, the image written past Windows' cache (the first MiB last), the
// end of the card emptied, all of it read back, and Windows told to look at it again
func writeCardHere(ctx context.Context, want Card, image string, log func(string)) error {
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
	switch {
	case want.Locked:
		return errors.New("the card is locked: slide the little switch on its side up, away from LOCK, and put it in again")
	case size > want.Size:
		return fmt.Errorf("the card is %s, and the image needs %s: a larger card", gb(want.Size), gb(size))
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(want.ID, `\\.\PhysicalDrive`))
	for _, v := range volumesOn()[uint32(n)] {
		log("Unmounting " + v.letter + ":")
		h, err := openDevice(`\\.\`+v.letter+":", windows.GENERIC_READ|windows.GENERIC_WRITE, 0)
		if err != nil {
			return fmt.Errorf("could not open %s: %w", v.letter, err)
		}
		defer windows.CloseHandle(h) // (held until the card is written: then it is let go)
		locked := false
		for range 20 {
			if _, err := ioctl(h, fsctlLockVolume, nil, nil); err == nil {
				locked = true
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if !locked {
			return fmt.Errorf("could not unmount %s: a program has a file on it open. Close it (and Explorer's window of it), and try again", v.letter)
		}
		if _, err := ioctl(h, fsctlDismountVolume, nil, nil); err != nil {
			return fmt.Errorf("could not unmount %s: %w", v.letter, err)
		}
	}
	h, err := openDevice(want.ID, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_FLAG_NO_BUFFERING|windows.FILE_FLAG_WRITE_THROUGH)
	if err != nil {
		return fmt.Errorf("could not open the card for writing: %w", err)
	}
	dev := os.NewFile(uintptr(h), want.ID)
	defer dev.Close()
	ioctl(h, ioctlDiskDeleteDriveLayout, nil, nil) // (no partitions now, for Windows to mount while it is written)
	log("Writing onto " + want.Device)
	fl := newFirstLast(dev)
	if err := copyTo(ctx, fl, img, size, log); err != nil {
		return err
	}
	if tail := int64(1 << 20); want.Size >= size+tail {
		if _, err := dev.WriteAt(aligned(int(tail)), (want.Size-tail)&^4095); err != nil {
			return fmt.Errorf("writing the end of the card: %w", err)
		}
	}
	if err := fl.flush(); err != nil {
		return err
	}
	log(fmt.Sprintf("Written: %d MiB.", size>>20))
	if err := compareCard(ctx, dev, img, size, log); err != nil {
		return err
	}
	ioctl(h, ioctlDiskUpdateProperties, nil, nil)
	log("The card is ready: you can take it out.")
	return nil
}
