# k15-studio

The easy way to use [k15](https://github.com/FileSherlock/k15): a folder of static files
becomes a bootable HTTPS server, with no tools to install.

## Use it

```bash
go build -o k15-studio .
./k15-studio
```

Your browser opens a page served only on `127.0.0.1`. (Is it the wrong browser? Press Enter
in the terminal, and open the new link it prints in the right one.) In it you choose what the site is for,
pick its folder, give it a name, and press one button:

| for | what it can do | what it does, in Go |
|---|---|---|
| an x86-64 server | publish to the server in one step (Let's Encrypt, the disk written from the host's rescue system, the server started), or make a disk image | k15's `./k15 publish`, `./k15 pack` (`tools/mkimage.py` on a built-in system) |
| an ARM64 server | start it on the server from its Debian (kexec), or make a disk image that UEFI starts | k15-arm's `make PLAT=hz` (`tools/mkimage.py` on a built-in system), `tools/hz.sh`, `tools/efidisk.py` |
| a Raspberry Pi 4 | make an SD card image for Raspberry Pi Imager ("Use custom") | k15-arm's `make PLAT=rpi4` (the same), and the card itself |

What it does is shown as it runs. A finished image is saved where you say, readable by you
only; where an older one of that name is, the page asks whether to replace it or keep both.
For publishing, the page knows how Hetzner Cloud and Linode start their rescue
systems (`docs/server.md` in k15; with `hcloud` and `linode-cli`, which must be on this
machine), and takes your own commands for other hosts. What would not work is said before
anything starts: a missing command, or a certificate of your own whose key is not ECDSA P-256 or
not the certificate's. A certificate that is for other names, or has ended, is used, and the
page says so. Ctrl-C (or
Stop) ends a job as it is: what it started is stopped too (SIGTERM, then SIGKILL after
five seconds), and a publish's key is removed from `/dev/shm`. A second Ctrl-C ends the
program at once.

Options: `-data DIR`, `-no-browser`.

### What this machine needs
Nothing but this program, for every system: no checkout and no assembler. The systems are
built into it, the code of each variant, the same for every site, certificate, key and
address, with the SHA-256 sums their `make systems` gave them:

- `internal/k15/systems/x86/`: k15's `x86-{dhcp,fixed}[-v6].bin` (DHCP or an IPv4 address of
  its own, IPv6 or not), and `boot.bin` and `efi.bin`, which make the disk around any of them;
- `internal/k15/systems/`: k15-arm's `hz-*` and `rpi4-*`, the same variants.

An image is a system with the descriptor, the key, the certificate chain and the site behind
it (k15's `tools/mkimage.py`, for both). That, and the rest of what their tools do, is
done here in Go (`internal/k15`): k15's Makefile, the Python of `tools/` (`gen.py` with
`ec.py`, `pack.py`, `mkimage.py`, `made.py`, `mkdisk.py`), `./k15 pack` and `./k15 publish`;
k15-arm's `efidisk.py` and `hz.sh`.

So no Python, `make`, NASM, `openssl` or `curl` is needed. What it still runs is `ssh`, to
reach a server: the system's own; and to publish, your host's command (`hcloud` or
`linode-cli`). Setup in the page says whether they are there.

### The same bytes as k15's tools
The port makes what k15's tools make, byte for byte:

- `os.bin`, `disk.img`, `kernel8.img` (each of a built-in system) and the hz `disk.img`;
- every file of the site and the certificate (`site.bin`, `site.json`, `page80.bin`, the
  `.inc` files, `ca.pem`), and the private CA's certificates a build makes when there is
  none (given the same key and serial number, which are random).

The tests build with `make` and with the port, from the same site and certificate, and
compare. Gzip is a port of zlib 1.3.1's deflate at level 9, which is what Python's gzip
uses. Brotli is [andybalholm/brotli](https://github.com/andybalholm/brotli) v1.3.0, which
at quality 11 and window 22 writes what brotli 1.2.0 does.

It follows k15 and k15-arm as they are at the commits `K15Commit` (`5227adf`) and
`ArmCommit` (`a84f03c`) name, on their main (`internal/k15/versions.go`): their systems, and
their tools. `./release.sh` takes what the two are now: it makes their systems
(`make systems`), copies them here, writes the commits into `versions.go` and this file, and
runs the tests; it commits nothing. A test says when a checkout's systems differ from those
built in. The SHA-256 of each k15 tool file the port does in Go is in its tests
(`internal/k15/versions_test.go`): where a tool differs, they fail and say which, and
`release.sh` stops, for what changed to be ported (then: `./release.sh ported`).

Every image is checked as `mkimage.py verify` checks it before it is saved: the system's
bytes, unchanged (on ARM but for the hz PE header's `SizeOfRawData`), and behind them
every number of the descriptor and of the site's tables that the system reads through,
which must lead inside the site, and a certificate chain whose first certificate is for
the key; and an x86 disk is made of an image that passes alone, as `mkdisk.py` makes it.
On ARM what port 80 says may be one byte less than `pack.py` allows (262,143 bytes): the
system finds how much of an answer is built in the low 18 bits of its end.

What differs:

- `made` says on its "packed with:" line that k15-studio packed the site. The rest is
  what k15's `make` writes at `5227adf`: its commit and assembler are those that made the
  built-in system (k15 `5227adf`, NASM 3.01), its defines that system's, so
  `tools/repro.sh system MADE` in k15 makes the system again from them; the hashes are the
  same. An ARM image has its `made` too, as k15-arm's `make` writes it at `a84f03c` (GNU as
  2.46: `make systems` there makes the built-in systems again).
- A built-in ARM system must say it is the plain variant of its name (no option of a test,
  no DEBUG, CRYPTO and TSO as its platform has them), as `mkimage.py shipped`
  checks, or it is not used.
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
`settings.json` and `form.json` (what the form said last, but for the commands of your own for
another host: they may hold an API token). A site is packed anew for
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
must carry that session in a header. Enter in the terminal prints a new link; using it ends
the session before, so there is one at a time. Calls that change something are JSON, from the page's
own origin. The page loads nothing from elsewhere (CSP). The program starts commands with
their arguments as a list, not through a shell, and checks every name, address and number
first. (A rescue command you type for another host is a shell command, and is run as one, as k15
does. What goes to a server over ssh is k15's own commands, with only checked names in them.)

### Tests
`go test ./...`:

- what the form refuses (a certificate or a host's command among it), and the job each
  choice makes;
- the session and its checks, the new link Enter makes, and what is kept of the form;
- saving: a folder to make, a file there already;
- the SD card image, read back through its FAT (and by `fsck.fat` if dosfstools is there);
- the built-in systems against their sums, and what Setup checks;
- with the checkouts beside this one, and Python with `cryptography` for the comparisons
  (`K15=` and `K15ARM=` say where they are): that k15's tools are the ones the port
  follows; the port against them, piece by piece, and whole images and their `made`
  against `make`; `MkImageX86` and `VerifyImageX86` (x86), `MkImage` and `VerifyImage`
  (ARM) against k15's `mkimage.py`, for every built-in system (the same bytes;
  and what both refuse, and why, in the same words, tampered images among it); `MkDisk`
  against `mkdisk.py` on the same images; and the built-in systems against those the
  checkouts' `make systems` made, and against what k15-arm's `make` assembles;
- the studio's jobs (`TestJobsForReal`): x86's, ARM's and the Pi's; two of them with a
  certificate folder of your own, which must come out untouched. Run with an empty `PATH`
  (`go test -c -o /tmp/s && PATH= /tmp/s -test.run Real`), this shows that no program is
  used to make an image;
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
  Raspberry Pi 4; Raspberry Pi 5 when k15-arm has it) is built in the k15 repos and shipped
  here. No NASM, Python or OpenSSL on the user's machine.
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
machine (x86-64 and ARM64 servers, the Pi 4's SD card), all of k15's and k15-arm's tools
in Go, byte-identical (no Python, make, openssl or curl), and the ready-made systems for
all three, built in: no checkout and no assembler is needed for any of them. k15
(`5227adf`) and k15-arm (`a84f03c`) each build a system once (`make systems`) that reads
the site, certificate and key behind it at start. Not yet: a run on macOS or Windows (it
builds for them, and nothing it does to make an image needs a program; publishing needs
their `ssh`). A checkout made by git for Windows has the same files (`.gitattributes`: LF,
and the systems as they are). No Pi 5 (k15-arm has no target for it). Let's Encrypt for
ARM64 servers and the Pi is not there either: k15-arm has no such step.
