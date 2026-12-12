# k15-studio

The easy way to use [k15](https://github.com/FileSherlock/k15): a folder of static files
becomes a bootable HTTPS server, with no tools to install.

## Use it

```bash
go build -o k15-studio .
./k15-studio
```

Your browser opens a page served only on `127.0.0.1`. In it you choose what the site is for,
pick its folder, give it a name, and press one button:

| for | what it can do | what it does, in Go |
|---|---|---|
| an x86-64 server | publish to the server in one step (Let's Encrypt, the disk written from the host's rescue system, the server started), or make a disk image | k15's `./k15 publish`, `./k15 pack` |
| an ARM64 server | start it on the server from its Debian (kexec), or make a disk image that UEFI starts | k15-arm's `make PLAT=hz` (`tools/mkimage.py` on a built-in system), `tools/hz.sh`, `tools/efidisk.py` |
| a Raspberry Pi 4 | make an SD card image for Raspberry Pi Imager ("Use custom") | k15-arm's `make PLAT=rpi4` (the same), and the card itself |

What it does is shown as it runs. A finished image is saved where you say, readable by you
only. For publishing, the page knows how Hetzner Cloud and Linode start their rescue
systems (`docs/server.md` in k15), and takes your own commands for other hosts. Ctrl-C (or
Stop) ends a job as it is: what it started is stopped too (SIGTERM, then SIGKILL after
five seconds), and a publish's key is removed from `/dev/shm`. A second Ctrl-C ends the
program at once.

Options: `-k15 DIR`, for x86-64 (otherwise found beside the program, beside or in the
working folder, or in `~/code`; also set under Setup), `-data DIR`, `-no-browser`.

### What this machine needs
For ARM64 servers and the Raspberry Pi: nothing but this program. k15-arm's systems are
built into it (`internal/k15/systems/`: the code of each variant, the same for every site,
from k15-arm's `make systems`, with their SHA-256 sums), and what k15-arm's tools do to make
an image of one is done here in Go: `tools/mkimage.py` puts the descriptor, the key, the
certificate chain and the site behind the system; nothing is assembled. Variants: `hz` and
`rpi4`, each with an IPv4 address of its own or DHCP, with IPv6 or not.

For x86-64: the k15 checkout, whose source is what is assembled. The work of its tools is
done here, in Go (`internal/k15`): the Makefile, the Python of `tools/` (`gen.py` with
`ec.py`, `pack.py`, `mkdisk.py`, `made.py`, `jcc.py`), `./k15 pack` and `./k15 publish`.

So no Python, `make`, `openssl` or `curl` is needed, for any of them. What it still runs:

- `nasm` for x86-64 (k15 is checked with NASM 3.01);
- `ssh` to reach a server, which is the system's own;
- `git`, if there, for the commit `made` records.

Setup in the page says what is missing and how to get it.

### The same bytes as k15's tools
The port makes what k15's tools make, byte for byte:

- `os.bin`, `disk.img`, `kernel8.img` (of the built-in system) and the hz `disk.img`;
- every file of the site and the certificate (`site.bin`, `site.json`, `page80.bin`, the
  `.inc` files, `ca.pem`), and the private CA's certificates a build makes when there is
  none (given the same key and serial number, which are random).

The tests build with `make` and with the port, from the same site and certificate, and
compare. Gzip is a port of zlib 1.3.1's deflate at level 9, which is what Python's gzip
uses. Brotli is [andybalholm/brotli](https://github.com/andybalholm/brotli) v1.3.0, which
at quality 11 and window 22 writes what brotli 1.2.0 does.

It follows k15's tools as they are at commit `7e2a324` (on main): the SHA-256 of each tool
file it does in Go is written into it (`internal/k15/versions.go`). Any commit whose tool
files are those will do; the source (`src/`) is assembled as your checkout has it. With a
checkout whose tools differ, it makes nothing, so it never makes an image k15 itself would
not make. Setup says so, and which commit to check out; a new k15 needs a k15-studio made
for it. The ARM systems are k15-arm's at the commit `ArmCommit` names
(`internal/k15/versions.go`); a new one is `make systems` there and a copy of its
`systems/` into `internal/k15/systems/` (a test says when the two differ).

An ARM image is checked as `mkimage.py verify` checks it before it is saved: the system's
bytes, unchanged but for the hz PE header's `SizeOfRawData`, and every number of the
descriptor against the chain, the site and the variant. What port 80 says may be one byte
less than `pack.py` allows (262,143 bytes): the system finds how much of an answer is
built in the low 18 bits of its end.

What differs:

- `made` says on its "packed with:" line that k15-studio packed the site. The hashes in it
  are the same.
- Publish checks certificates with Go's TLS and x509 in place of openssl. A certificate
  must be for server use, and a name must be in its subjectAltName (no fallback to the
  common name). Both are stricter, never looser.
- `hz.sh deploy` sends the image with `ssh … 'cat > /root/k15.img'` in place of `scp`. It
  lands readable by root only, and an IPv6 address works as the host.
- After `hz.sh deploy`, `wait` takes any TCP connection to port 443 as a sign that k15 runs.
  But kexec comes a second after the deploy returns, and until then the old Debian (or
  whatever it runs) may answer there. The studio waits two seconds, then until port 443
  answers TLS with the image's own certificate.

**Found on the way, and fixed in k15 (`7e2a324`):** `tools/pack.py` called `mimetypes.init([])`
so as not to read the machine's MIME tables, but Python's `init` reads its `knownfiles`
(`/etc/mime.types` and others) all the same whenever it is given a list. A file's
Content-Type, and with it `site.bin`, could differ from machine to machine: a `.deb` was
`application/vnd.debian.binary-package` here, and `application/x-debian-package` with
Python's own table. `pack.py` now uses a `mimetypes.MimeTypes()` of its own, which has
Python's table alone, and so does the port. k15's `tools/repro.sh` checks it, by packing
a site under another machine's `/etc/mime.types`.

### Where things are kept
`~/.local/share/k15-studio`, readable by you only: `builds/` (an image and what made it, one
folder per system and name), `certs/` (the private certificates made here, used again for
the same names, so a CA you have trusted stays good), `firmware/` (the Pi's),
`settings.json` and `form.json` (what the form said last). A site is packed anew for
every build. A certificate folder of your own is read and nothing more: nothing in it is
made, moved or changed (if its key is readable by others, the log says so). A publish keeps nothing here: its key and certificate live at the end of the
server's disk, and while it runs they are in a folder in `/dev/shm` that is removed after.

### The Raspberry Pi 4
The SD card image is an MBR with one FAT32 partition: `config.txt` (`arm_64bit=1`,
`kernel=kernel8.img`, `enable_uart=1`), the firmware (`start4.elf`, `fixup4.dat`,
`bcm2711-rpi-4-b.dtb`) and `kernel8.img`. The firmware is downloaded from
[raspberrypi/firmware](https://github.com/raspberrypi/firmware) at release 1.20260915
(commit `6f0881cb`), and each file must have the size and git hash that release lists, or
it is not used; or it comes from a folder you choose. The same files make the same image,
byte for byte. k15 has not yet run on a real Pi 4.

### How the page is protected
It can reach private keys, so: it is served on `127.0.0.1` only, to requests that name that
address (not a name a DNS rebinding points there). The link the program opens (and
prints) holds a token that works once: the page trades it for a session, and every call
must carry that session in a header. Calls that change something are JSON, from the page's
own origin. The page loads nothing from elsewhere (CSP). The program starts commands with
their arguments as a list, not through a shell, and checks every name, address and number
first. (A rescue command you type for another host is a shell command, and is run as one, as k15
does. What goes to a server over ssh is k15's own commands, with only checked names in them.)

### Tests
`go test ./...`:

- what the form refuses, and the job each choice makes;
- the session and its checks;
- the SD card image, read back through its FAT (and by `fsck.fat` if dosfstools is there);
- the built-in ARM systems against their sums;
- with the checkouts beside this one, and Python with `cryptography` for the comparisons
  (`K15=` and `K15ARM=` say where they are): the port against k15's tools, piece by piece
  and whole images against `make`; `MkImage` and `VerifyImage` against k15-arm's
  `mkimage.py`, for every built-in system (the same bytes; and what both refuse, and why,
  in the same words), and the built-in systems against what k15-arm's `make` assembles;
- the studio's jobs (`TestJobsForReal`): ARM's and the Pi's always, x86's on the real k15
  checkout; one of them with a certificate folder of your own, which must come out
  untouched. Run with a `PATH` that has no `python3` and no `make`, this shows that neither
  is used;
- publish's parts: what counts as the machine's identity, the key and request it makes,
  and certificates against a CA of the test's own, at a site served here;
- a stopped job ends what its command left running.

The comparisons with Python are made where Python has zlib 1.3.1 and brotli 1.2.0, which
is what the port does: with others (zlib-ng, say) Python's bytes differ, and they are
skipped, saying so.

`internal/k15/hosttest.sh` is k15's own `tools/hosttest.sh`, with its `k15 publish` done by
the port (`internal/k15/k15go`). It runs a made-up machine whose disk is a file, booted in
QEMU, and checks how publish treats it:

```bash
K15_HOSTTEST=1 go test -run HostTest -timeout 10m ./internal/k15
```

All 28 of its checks pass (about two and a half minutes).

## Plan

- **One download.** A single Go program for each system: Linux, macOS and Windows,
  on x86-64 and ARM.
- **Ready-made system.** The k15 system part for each platform (x86-64, ARM64 servers,
  Raspberry Pi 4, Raspberry Pi 5) is built in the k15 repos and shipped here. No NASM,
  Python or OpenSSL on the user's machine.
- **Everything in Go.** The tool adds the site, certificate and key to the system. It is a
  port of k15's tools and must give byte-identical images. The Python stays in k15 as the
  reference.
- **A local web page.** Starting the tool opens a page in the browser, served only on
  `127.0.0.1` and protected by a one-time token, because it can reach the private key.
- **Getting it onto a machine.**
  - A server: deployed over the system's own `ssh`, as `./k15 publish` does today.
    `certbot` keeps running on the server.
  - A Raspberry Pi: the tool saves the image, and you write it to an SD card with
    Raspberry Pi Imager ("Use custom").

### Where it stands
Done: the Go program, the local page with its one-time token, getting the image onto a
machine (x86-64 and ARM64 servers, the Pi 4's SD card), and all of k15's tools in Go,
byte-identical (no Python, make, openssl or curl). The ready-made system for ARM64 servers
and the Pi 4: built in, no checkout and no assembler needed. Not yet: x86-64's, which waits
for the change in k15 below; until then x86-64 needs the k15 checkout and NASM, and the
program runs on Linux only. No Pi 5 (k15-arm has no target for it). Let's Encrypt for
ARM64 servers and the Pi is not there either: k15-arm has no such step.

## Still to be done in k15

k15-arm builds its system once (`make systems`) and finds the site, certificate and key
appended to it at start, without lowering its security rules: that is what is built in
here. k15 (x86-64) has to change the same way; today every x86-64 image is still assembled
with its site and key inside.
