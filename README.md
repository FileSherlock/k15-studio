# k15-studio

The easy way to use [k15](https://github.com/FileSherlock/k15): a folder of static files
becomes a bootable HTTPS server, with no tools to install.

## Get it
Download the program for your system from the
[Releases page](https://github.com/FileSherlock/k15-studio/releases):

- Linux: `k15-studio-linux-amd64` or `k15-studio-linux-arm64`
- macOS: `k15-studio-darwin-arm64` (Apple Silicon) or `k15-studio-darwin-amd64` (Intel)
- Windows: `k15-studio-windows-amd64.exe` or `k15-studio-windows-arm64.exe`

`SHA256SUMS` beside them has their sums (`sha256sum -c SHA256SUMS --ignore-missing`, or
`shasum -a 256 -c SHA256SUMS --ignore-missing` on macOS). It is one file, with everything it
needs in it; publishing uses the system's `ssh`. Nothing is installed: to remove the program,
delete the file (and `~/.local/share/k15-studio`, where it keeps its builds, certificates and
settings).

On Linux and macOS, make it executable and start it:

```bash
chmod +x k15-studio-linux-amd64
./k15-studio-linux-amd64
```

On Windows, run `k15-studio-windows-amd64.exe` (or `arm64`). The Windows files are not signed
yet, so the first start brings SmartScreen ("Windows protected your PC": press "More info",
then "Run anyway"). The macOS files are signed with an Apple Developer ID (if Gatekeeper still
asks on a download that is not notarized, run
`xattr -d com.apple.quarantine k15-studio-darwin-arm64` once, or allow it in System Settings,
Privacy & Security, "Open Anyway").

Or build it from the source, with Go:

```bash
go build -o k15-studio .
./k15-studio
```

## Use it
Your browser opens a page served only on `127.0.0.1`. (Is it the wrong browser? Press Enter
in the terminal, and open the new link it prints in the right one.) In it you choose what the
site is for, pick its folder, give it a name, and press one button:

| for | what it can do |
|---|---|
| an x86-64 server | publish to the server in one step (Let's Encrypt, the disk written from the host's rescue system, the server started), or make a disk image |
| an ARM64 server | start it on the server from its Debian (kexec), or make a disk image that UEFI starts |
| a Raspberry Pi 4 | write its microSD card here, then find the Pi on the network; or make an SD card image for Raspberry Pi Imager ("Use custom") |

What it does is shown as it runs. A finished image is saved where you say, readable by you
only; where an older one of that name is, the page asks whether to replace it or keep both.
With each file the page says how to use it: the QEMU command that starts an x86-64 image on
this machine, how an image gets onto a server's disk by hand, and how a private certificate
gets into your browsers.

What few need is under More settings (further names, fixed addresses, the key's file, the
disk, headers), and what is set there is named while it is folded.

### Publishing
<!-- hosts: how publishing reaches Hetzner Cloud and Linode, as it is today -->
For publishing, the page knows how Hetzner Cloud and Linode start their rescue systems
(`docs/server.md` in k15), and asks them itself, through their APIs, with an API token of
your account: nothing of theirs is installed. Where `hcloud` or `linode-cli` is set up on this
machine, or `HCLOUD_TOKEN`, `LINODE_CLI_TOKEN` or `LINODE_TOKEN` is set, the page uses that
token and says where it is from; else it asks for one (Hetzner: the console, your project,
Security, API tokens, Read & Write; Linode: Cloud Manager, your profile, API Tokens, Read/Write
for Linodes), checks it with the host, and keeps it. There is no address to type: the page
lists the project's servers (or the account's Linodes, with the two configurations of the
one-time setup, found by their labels helper and k15), and takes the project's SSH key that
this machine has. For an ARM server at Hetzner it lists the project's ARM servers. For other
hosts it takes your own commands, or a server that is in its rescue system already.
<!-- end hosts -->

What would not work is said before anything starts: a token the host refuses, or a certificate of
your own whose key is not ECDSA P-256 or not the certificate's. A certificate that is for
other names, or has ended, is used, and the page says so.

Before a publish the page looks at what would otherwise cost the server's site some minutes:
whether the name points at the server, whether ssh here has the key that the rescue system
gets (a key with a passphrase has to be in the agent: `ssh-add`), whether the host shows the
server at that address, and at Linode whether it has the two configurations. Where no site with a valid certificate answers, it asks whether the
server is a new one; that is never kept, so a later publish has the server prove that it is
the same one. The site is packed before the server is touched. If ssh does not get into the
rescue system, the server is started from its disk again, as it was (where the page knows the
command for that).

Let's Encrypt's certificates last 90 days, and nothing renews them by itself. The sites you
published are at the top of the page, with the day their certificate ends: from 30 days
before it the button beside a site says Renew (before that, Update: it publishes what is in
the folder now). So that the day is not missed, Remind me puts it into your calendar (a
calendar file, opened with what this system keeps calendars in), and the program says in the
terminal, when it starts, which sites are due.

### Your sites, and whether they answer
At the top of the page are your sites: the ones published, and the Pis a card was written
for here (with where each is, and Write a card again, which fills in the form as it was).
While the page is open, each is asked every minute whether it answers: over HTTPS, its
certificate checked (a Pi's with its own CA), and that it is k15 that answers. The page
says how long that took, and when a certificate ends within 30 days; one that stops
answering is said in red, and in a notification of the browser's, where you allowed them
(Tell me when one stops answering). A Pi whose address is from your router is looked for on
the network when it is not where it was, and the list keeps where it was found. Nothing is
asked while the page is closed or hidden.

A Pi whose card was written with Monitoring ticked (under More settings; off as it comes)
says more there: its temperature, what its firmware complains of (too little voltage, the
clock capped, throttled, the soft temperature limit; nothing if it is content), how busy
each processor was, handshakes and requests a second, how long it has been up, and frames
lost. The rates are those since the page asked before (a minute; the first time, two
seconds). The Pi writes these numbers over the end of what its port 80 says, which then
always sends visitors to https://; the page reads them there (as k15-arm's `tools/mon.py`
does). Anyone who reaches port 80 can read them, and nothing signs them: do not tick it for
a Pi whose numbers are nobody's business. A site without them shows what it did before.
Seen on a Pi 4 started over the network with such a system (k15-arm `adbd8ae`): the page
showed its numbers, the same as `mon.py` did; a card written with the tick has not been
tried in a Pi yet.

### Stopping
Quit in the page, or Ctrl-C in the terminal, ends the program. Ctrl-C (or Stop) ends a job as
it is: what it started is stopped too (SIGTERM, then SIGKILL after five seconds), and a
publish's key is removed (from `/dev/shm` on Linux; elsewhere from the system's folder for
temporary files). A second Ctrl-C ends the program at once.

Options: `-data DIR` (where things are kept), `-no-browser` (print the page's link, open no
browser).

### What this machine needs
Nothing but this program, for every system: no checkout, no assembler, no Python, `make`,
NASM, `openssl` or `curl`. The systems are built into it. What it still runs is `ssh`, to
reach a server. Setup in the page says whether it is there.

### Where things are kept
`~/.local/share/k15-studio` (or `$XDG_DATA_HOME/k15-studio`), readable by you only:
`builds/` (an image and what made it, one folder per system and name), `certs/` (the private
certificates made here, used again for the same names, so a CA you have trusted stays good),
`firmware/` (the Pi's), `reminders/` (the calendar files of Remind me), `published.json`
(the sites published, when their certificates end, and what the form said), `pis.json` (the
Pis a card was written for, where they are, and what the form said), `settings.json` and `form.json` (what the form said last, but for the
commands of your own for another host: they may hold an API token), and `tokens.json`, the
API tokens given in the page, one for each host, readable by you only (Forget in the page
removes one). A token that `hcloud` or `linode-cli` has, or the environment, is used from
there and not copied. A site is packed anew for
every build. A certificate folder of your own is read and nothing more: nothing in it is made,
moved or changed (if its key is readable by others, the log says so). A publish keeps nothing
here: its key and certificate live at the end of the server's disk, and while it runs they are
in a folder in `/dev/shm` (on Linux; elsewhere among the temporary files) that is removed
after.

### The Raspberry Pi 4
Put the microSD card into this machine (its card reader, or one on USB), pick the Pi and the
folder, and press Write the card. The page lists the cards and USB sticks in it as they come
and go, and picks the card where there is one; before it writes, it says what is on the
card now (labels, sizes, where it is mounted). The job makes the image, unmounts what is
mounted from the card, writes the image over the whole card (and the last MiB of it, where
a GPT keeps its copy), reads it back past the cache to check it, and leaves it unmounted.
Your system asks for your password, in its own way; nothing is installed for it:

- Linux: UDisks (over D-Bus) lists the cards and opens one, and polkit asks, as for GNOME
  Disks (where it has been given lately, it is not asked again).
- macOS: `diskutil` lists, unmounts and ejects; `authopen` (in `/usr/libexec`) asks for an
  administrator's password and opens the raw disk.
- Windows: the physical drives on USB or SD (not the one Windows is on); k15-studio starts
  itself again as an administrator (Windows asks first), and that copy locks and dismounts
  the card's volumes, writes past the cache (the first MiB last, so that Windows mounts
  nothing half written), checks it, and says how far it is through a file beside the image.

Then put the card into
the Pi, connect it to your router with a cable and plug in its power: the page waits for
the Pi, asking its address every few seconds, and says when it answers (k15 says
`Server: k15`, also on port 80: a plain `HEAD /` tells it from anything else), with the
link to the site. A Pi that gets its address by DHCP is looked for on all of this
machine's network (its block of 256). Writing the card has run on Linux; on Windows the
program was tried and worked (2026-12-19); on macOS it is built, and not yet tried there. Saving the image for Raspberry Pi Imager is
there on every system.

When you pick the Pi, the page fills in an address of its own for it, fixed: one on this
machine's network (from .50, else .200, of its block of 256) that nothing answers on just
then (a connection to 443, 80 or 22, refused or taken, is an answer; on Linux, so is one in
the ARP table). The certificate is for that address, so it must not change; if your router
hands out addresses up to there, pick another.

The SD card image is an MBR with one FAT32 partition: `config.txt` (`arm_64bit=1`,
`kernel=kernel8.img`, `enable_uart=1`, `force_turbo=1`), the firmware (`start4.elf`, `fixup4.dat`,
`bcm2711-rpi-4-b.dtb`) and `kernel8.img`. The firmware is downloaded from
[raspberrypi/firmware](https://github.com/raspberrypi/firmware) at release 1.20260915
(commit `6f0881cb`), and each file must have the size and git hash that release lists, or
it is not used; or it comes from a folder you choose. The same files make the same image,
byte for byte. k15 has run on a Pi 4 Model B (k15-arm 0e0651a: all four cores, the site over TLS 1.3),
with its address from DHCP (an SD card made here) and with one built in; IPv6 has not been
tried there yet. A card written by the page (a USB card reader, 7.8 GB) started a Pi 4, and
the page found it at its fixed address, which served the site with the card's own CA.

`force_turbo=1` keeps the Pi's clock at 1.5 GHz, the clock k15 is measured at (k15-arm's
`docs/status.md`: 5,700 new TLS 1.3 connections a second): without it the firmware lowers
the clock a minute after the start, to about a third. With Run the Pi at 1.8 GHz ticked
(under More settings; off as it comes) `config.txt` says `arm_boost=1` too: about a tenth
more, and about 8 degrees warmer under load. A card written with either line has not been
tried in a Pi from here yet; k15-arm measured with them on a Pi 4 started over the network.

### How the page is protected
It can reach private keys, so: it is served on `127.0.0.1` only, to requests that name that
address (not a name a DNS rebinding points there). The link the program opens (and prints)
holds a token that works once: the page trades it for a session, and every call must carry
that session in a header. Enter in the terminal prints a new link; using it ends the session
before, so there is one at a time. Calls that change something are JSON, from the page's own
origin. The page loads nothing from elsewhere (CSP). An API token stays in the program: the
page is told only where it is from, and it goes to `api.hetzner.cloud` and `api.linode.com`
alone, over TLS. The program starts commands with their
arguments as a list, not through a shell, and checks every name, address and number first.
(A rescue command you type for another host is a shell command, and is run as one, as k15
does. What goes to a server over ssh is k15's own commands, with only checked names in them.)

## How it is made
The program is a port of k15's and k15-arm's tools to Go, and makes the same images, byte
for byte. What it ports, how that is tested, how it follows k15 (`release.sh`), and the plan:
[docs/port.md](docs/port.md).

## License
k15-studio is free software under the GNU Affero General Public License, version 3
([LICENSE](LICENSE)). Copyright (C) 2026 FileSherlock. It comes with no warranty.
The program has in it, under their own licenses: [andybalholm/brotli](https://github.com/andybalholm/brotli) (MIT),
[godbus/dbus](https://github.com/godbus/dbus) (BSD 2-Clause), Go's `golang.org/x/sys` (BSD 3-Clause), and a port
of zlib's deflate (`internal/zlib9`; the zlib license). The Raspberry Pi firmware it puts on a card is
downloaded from Raspberry Pi, under their license, and is not part of this repository.
