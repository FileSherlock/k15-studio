# To do

## k15-studio
- Windows: tried, all working (2026-12-19, `3890be7`), and released in `v0.1.1`. Left:
  SmartScreen's and UAC's warnings. `release.yml`, `.github/signpath.xml` and `internal/winres`
  (PE `VS_VERSION_INFO`: `ProductName`, `ProductVersion` and the rest) are ready for SignPath
  Foundation, and 2FA is on: apply at `https://signpath.org/apply`, and once approved set
  `SIGNPATH_API_TOKEN` and `SIGNPATH_ORGANIZATION_ID` and add the `Code signing policy` section
  to `README.md` ([docs/signpath.md](signpath.md)).
- Mac: `k15-studio-darwin-amd64` and `k15-studio-darwin-arm64` are signed with an Apple
  Developer ID and released in `v0.1.1`. Left: notarize them (so Gatekeeper needs no
  `xattr -d com.apple.quarantine` on a browser download), and try the page, an image and the
  card writer (`diskutil` and `authopen`) on a Mac.
- Keep debugging out of the page: serial output, overlays and debug builds are for developers.
- Monitoring, optional and small: the page does it while it is open (Your sites), and a
  Pi made with Monitoring ticked says there how warm and how busy it is (k15-arm's `MON=1`,
  read from its port 80). Next:
  - Write a card with the tick and start a Pi from it (so far: the image is `make MON=1`'s,
    byte for byte, and the page read a Pi started over the network with such a system).
  - `k15-studio -watch`: the same without the page, for a machine that is always on (a
    line in the terminal or the journal; a mail only if an address is given).
  - The same for the servers: k15 has `make MON=1` since `bae3ca7`, and the port knows
    such a system (docs/port.md), but `make systems` there makes none, so none is built
    in; hz has none yet.
  - Fuzzed like x86 on 2026-12-18 (k15's tlsfuzzer scripts, 200,000 damaged ClientHellos,
    127,000 malformed frames, and every byte of port 80 under load), in QEMU: k15-arm's
    virt system with `MON=1` and the hz system built in here; and over the network the
    Pi 4, with a test build of rpi4-dhcp-mon. All passed. The rpi4 systems built in run
    only on a Pi: fuzz a Pi started from a card written here.
- A Pi's card says `force_turbo=1` now (1.5 GHz; a tick for `arm_boost=1`, 1.8 GHz), and
  the systems are k15-arm `20ce054`'s (a generator of each processor's own, no EEE) and
  k15 `bae3ca7`'s (x86: a processor with nothing to do rests). To be seen: a Pi started
  from such a card (the clock, in Your sites with Monitoring ticked: what the firmware
  complains of, and how warm), and an x86 server published with the new system.
- A Pi with a name: by DHCP the page finds its address, but the name has to lead there
  (the router's address reservation and DNS, or the hosts file): say how for common routers,
  or write the hosts line with the password.
- A Pi on the internet: port forwarding on the router, and a Let's Encrypt certificate
  (DNS-01, through the DNS host's API, as the Hetzner and Linode tokens are kept).
