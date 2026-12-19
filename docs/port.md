# k15-studio: the port of k15's tools

What k15-studio does is what k15's and k15-arm's tools do, in Go. This is how, how it is
tested, and how it follows them. For using the program, see the [README](../README.md).

## What is built in
The systems are built into the program, the code of each variant, the same for every site,
certificate, key and address, with the SHA-256 sums their `make systems` gave them:

- `internal/k15/systems/x86/`: k15's `x86-{dhcp,fixed}[-v6].bin` (DHCP or an IPv4 address of
  its own, IPv6 or not), and `boot.bin` and `efi.bin`, which make the disk around any of them;
- `internal/k15/systems/`: k15-arm's `hz-*` and `rpi4-*`, the same variants, and
  `rpi4-*-mon`, the Pi's that say what the machine is doing (k15-arm's `MON=1`): twelve.

An image is a system with the descriptor, the key, the certificate chain and the site behind
it (k15's `tools/mkimage.py`, for both). That, and the rest of what their tools do, is
done here in Go (`internal/k15`): k15's Makefile, the Python of `tools/` (`gen.py` with
`ec.py`, `pack.py`, `mkimage.py`, `made.py`, `mkdisk.py`), `./k15 pack` and `./k15 publish`;
k15-arm's `efidisk.py` and `hz.sh`.

So no Python, `make`, NASM, `openssl` or `curl` is needed. What it still runs is `ssh`, to
reach a server: the system's own; and to publish, your host's command.

| for | what it does, in Go |
|---|---|
| an x86-64 server | k15's `./k15 publish`, `./k15 pack` (`tools/mkimage.py` on a built-in system) |
| an ARM64 server | k15-arm's `make PLAT=hz` (`tools/mkimage.py` on a built-in system), `tools/hz.sh`, `tools/efidisk.py` |
| a Raspberry Pi 4 | k15-arm's `make PLAT=rpi4` (the same; with monitoring `MON=1`), and the card itself |

## The same bytes as k15's tools
The port makes what k15's tools make, byte for byte:

- `os.bin`, `disk.img`, `kernel8.img` (each of a built-in system) and the hz `disk.img`;
- every file of the site and the certificate (`site.bin`, `site.json`, `page80.bin`, the
  `.inc` files, `ca.pem`), and the private CA's certificates a build makes when there is
  none (given the same key and serial number, which are random).

The tests build with `make` and with the port, from the same site and certificate, and
compare. Gzip is a port of zlib 1.3.1's deflate at level 9, which is what Python's gzip
uses. Brotli is [andybalholm/brotli](https://github.com/andybalholm/brotli) v1.3.0, which
at quality 11 and window 22 writes what brotli 1.2.0 does.

Every image is checked as `mkimage.py verify` checks it before it is saved: the system's
bytes, unchanged (on ARM but for the hz PE header's `SizeOfRawData`), and behind them
every number of the descriptor and of the site's tables that the system reads through,
which must lead inside the site, and a certificate chain whose first certificate is for
the key; and an x86 disk is made of an image that passes alone, as `mkdisk.py` makes it.
On ARM what port 80 says may be one byte less than `pack.py` allows (262,143 bytes): the
system finds how much of an answer is built in the low 18 bits of its end.

Monitoring is k15-arm's `MON=1`, as k15's tools know it since `c7f7787`: `pack.py` gives
port 80's redirect a body, the line `k15 ` and 128 zeros (and refuses `MON=1` with a page);
a `-mon` system says what it is in the upper half of its SYSID's first word (`VMORE`, bit 0;
any other bit is refused), and `mkimage.py` makes and passes its image only if port 80's
answer ends with that line, which the system writes its numbers over. All of it is here
(`pack.go`, `mkimage.go`), in the tools' words. The page's reader of the numbers (`mon.go`)
follows k15-arm's `tools/mon.py`, but counts the seconds between two readings by the Pi's
own count of them, which it makes with the numbers, and not by this machine's clock.

k15 has the variant itself since `bae3ca7` (`make MON=1`: bit 2 of an x86 SYSID's flags, the
name `-mon`, `-DMON` and `MON=1` in `made`), and `mkimage.go`, `mkimage_x86.go` and `made.go`
do with such a system what `mkimage.py` and `made.py` do (the tests assemble one with the
checkout's `make` and compare the image, `made` and what verify says). But k15's
`make systems` makes no such system, so none is built in: the page has monitoring for a Pi
alone, and an x86 build with it is refused.

## Following k15: release.sh
It follows k15 and k15-arm as they are at the commits `K15Commit` (`423b84d`) and
`ArmCommit` (`a61c40f`) name, on their main (`internal/k15/versions.go`): their systems, and
their tools. `./release.sh` takes what the two are now: it makes their systems
(`make systems`), copies them here, writes the commits into `versions.go` and this file, and
runs the tests; it commits nothing. A test says when a checkout's systems differ from those
built in. The SHA-256 of each k15 tool file the port does in Go is in its tests
(`internal/k15/versions_test.go`): where a tool differs, they fail and say which, and
`release.sh` stops, for what changed to be ported (then: `./release.sh ported`).

## What differs
- `made` says on its "packed with:" line that k15-studio packed the site. The rest is
  what k15's `make` writes at `423b84d`: its commit and assembler are those that made the
  built-in system (k15 `423b84d`, NASM 3.01), its defines that system's, so
  `tools/repro.sh system MADE` in k15 makes the system again from them; the hashes are the
  same. An ARM image has its `made` too, as k15-arm's `make` writes it at `a61c40f` (GNU as
  2.46: `make systems` there makes the built-in systems again).
- A built-in ARM system must say it is the plain variant of its name (no option of a test,
  no DEBUG, CRYPTO and TSO as its platform has them), as `mkimage.py shipped`
  checks, or it is not used.
- Publish checks certificates with Go's TLS and x509 in place of openssl. A certificate
  must be for server use, and a name must be in its subjectAltName (no fallback to the
  common name). Both are stricter, never looser.
- `hz.sh deploy` sends the image with `ssh … 'cat > /root/k15.img'` in place of `scp`. It
  lands readable by root only, and an IPv6 address works as the host.
- Publish makes the whole image once before the machine goes into its rescue system (with a
  certificate of no worth), so a site that cannot be packed is found while the old one still
  serves. It gives up when the rescue system has refused the ssh keys 20 times, not only after
  five minutes, and then starts the machine from its disk if there is a command for that.
  Commands of your own are run by `bash` (or `sh`), on Windows by `cmd.exe`.
- The hosts' rescue systems are started through their HTTP APIs, not by running `hcloud` or
  `linode-cli`: at Hetzner `enable_rescue` (linux64, with the project's key that ssh here
  has), waited for, then `reset`, and a `reset` alone where the rescue system takes no key;
  at Linode a `reboot` into the helper's configuration, and one into k15's to start it. The
  token comes from the page, the environment (`HCLOUD_TOKEN`, `LINODE_CLI_TOKEN`,
  `LINODE_TOKEN`) or the CLIs' own settings (`cli.toml`, `linode-cli`), in that order.
- After `hz.sh deploy`, `wait` takes any TCP connection to port 443 as a sign that k15 runs.
  But kexec comes a second after the deploy returns, and until then the old Debian (or
  whatever it runs) may answer there. The studio waits two seconds, then until port 443
  answers TLS with the image's own certificate.

## Found on the way, and fixed in k15 (`7e2a324`)
`tools/pack.py` called `mimetypes.init([])`
so as not to read the machine's MIME tables, but Python's `init` reads its `knownfiles`
(`/etc/mime.types` and others) all the same whenever it is given a list. A file's
Content-Type, and with it `site.bin`, could differ from machine to machine: a `.deb` was
`application/vnd.debian.binary-package` here, and `application/x-debian-package` with
Python's own table. `pack.py` now uses a `mimetypes.MimeTypes()` of its own, which has
Python's table alone, and so does the port. k15's `tools/repro.sh` checks it, by packing
a site under another machine's `/etc/mime.types`.

## Tests
`go test ./...`:

- what the form refuses (a certificate or a host's command among it), and the job each
  choice makes;
- the session and its checks, the new link Enter makes, and what is kept of the form;
- what is looked at before a publish (DNS, the host's server and key, the keys ssh has, the
  site that answers), the list of published sites, and that no option of the k15 tool's is
  named on the page;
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
  checkouts' `make systems` made, and against what k15-arm's `make` assembles (the Pi's
  also with `MON=1`: the same `kernel8.img` and `made`);
- the studio's jobs (`TestJobsForReal`): x86's, ARM's and the Pi's; two of them with a
  certificate folder of your own, which must come out untouched. Run with an empty `PATH`
  (`go test -c -o /tmp/s && PATH= /tmp/s -test.run Real`), this shows that no program is
  used to make an image;
- publish's parts: what counts as the machine's identity, the key and request it makes,
  and certificates against a CA of the test's own, at a site served here;
- a site that cannot be packed, or a rescue system that takes no key: the machine is left, or
  started, as it was;
- a stopped job ends what its command left running;
- monitoring: the numbers at the end of what port 80 says, the rates of two readings, and
  a site without them; and `FuzzMon`, for whatever else may answer on a port 80
  (`go test -run XXX -fuzz FuzzMon -fuzztime 90s .`: no panic, and nothing the page cannot
  show);
- `TestVerifyFuzzAgainstPython`: good images of systems built in (ARM, the Pi's with
  monitoring among them, and x86), each changed at random in up to three places (a number
  of the descriptor's or the site's tables', the chain's frame, the key, port 80's answer,
  the system and what it says of itself, the length), with values at an edge. Of every one
  `VerifyImage` and `VerifyImageX86` say what `mkimage.py verify` says, word for word, and
  do not panic. 150 of each system in `go test`; `K15_FUZZ=100000` (and `K15_FUZZ_SEED=`)
  for more.
- `TestLinkedPEVersionInfo` (`internal/winres`): links the `.syso` version resources into
  Windows `amd64` and `arm64` executables and reads back their PE `.rsrc` `VS_VERSION_INFO`
  attributes.

The comparisons with Python are made where Python has zlib 1.3.1 and brotli 1.2.0, which
is what the port does: with others (zlib-ng, say) Python's bytes differ, and they are
skipped, saying so. Without the checkouts they are skipped too, so `go test ./...` passes
on a machine that has only this one (the release workflow runs it so).

`internal/k15/hosttest.sh` is k15's own `tools/hosttest.sh`, with its `k15 publish` done by
the port (`internal/k15/k15go`). It runs a made-up machine whose disk is a file, booted in
QEMU, and checks how publish treats it:

```bash
K15_HOSTTEST=1 go test -run HostTest -timeout 10m ./internal/k15
```

All 28 of its checks pass (about two and a half minutes).

## Releases
A tag `v*` pushed to GitHub runs `.github/workflows/release.yml`: `go vet` and `go test`,
then the program for Linux, macOS and Windows on x86-64 and ARM64 (`CGO_ENABLED=0`,
`-trimpath`, with PE `VS_VERSION_INFO` from `internal/winres` in the Windows files, signed
through SignPath once `SIGNPATH_API_TOKEN` and `SIGNPATH_ORGANIZATION_ID` are set) and their
`SHA256SUMS`, as the run's artifact, and the release with the files for Linux and Windows and
their sums ([docs/signpath.md](signpath.md)). The two `darwin` files from the artifact are
signed on a Mac with an Apple Developer ID and uploaded to the release with `gh release upload`
(with `SHA256SUMS` updated). Run by hand, the workflow makes the artifact (using SignPath's
`test-signing` policy when set), and no release.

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
(`423b84d`) and k15-arm (`a61c40f`) each build a system once (`make systems`) that reads
the site, certificate and key behind it at start. The release workflow builds the one
download for each system, and Windows has been run; macOS is signed and released, and not
yet tried end to end there. A checkout made by git for Windows has the same files
(`.gitattributes`: LF, and the systems as they are). No Pi 5 (k15-arm has no target for
it). Let's Encrypt for ARM64 servers and the Pi is not there either: k15-arm has no such
step.
