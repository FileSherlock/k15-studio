# To do

## k15-studio
- Write the card on macOS and Windows too (Linux does, through UDisks): macOS's
  `authopen` or a privileged helper, Windows' raw `\\.\PhysicalDriveN` as an administrator.
- Keep debugging out of the page: serial output, overlays and debug builds are for developers.
- Monitoring, optional and small (next):
  - "Your sites" for every site, the Pis too (not only those published): each checked
    while the page is open, every minute (up or not, how long it took, the certificate's
    days left), with a notification from the browser when one stops answering.
  - `k15-studio -watch`: the same without the page, for a machine that is always on (a
    line in the terminal or the journal; a mail only if an address is given).
  - What the site itself could say needs k15: a few counters (uptime, requests, TLS
    handshakes, frames lost) at a fixed path, built in only when asked for.
- A Pi with a name: by DHCP the page finds its address, but the name has to lead there
  (the router's address reservation and DNS, or the hosts file): say how for common routers,
  or write the hosts line with the password.
- A Pi on the internet: port forwarding on the router, and a Let's Encrypt certificate
  (DNS-01, through the DNS host's API, as the Hetzner and Linode tokens are kept).

## k15-arm
- A `make` target for a debug image for the netboot rig (`DEBUG=1`, `dtoverlay=disable-bt`).
- The Pi 4, not yet seen: IPv6, the watchdog reset, a DHCP renewal, a day's uptime, the rates.
- The Pi 4 at full power (next): every core that takes frames polls its ring without
  rest; only one with none `wfi`s (poll.s `rest`). An idle turn could `wfe`, woken by the
  generic timer's event stream (`CNTKCTL_EL1.EVNTEN`, every ~10-100 µs): no interrupts to
  set up, latency at most one period. Or the GENET's interrupt through the GIC-400 and
  `wfi`. Measure first: a USB power meter, the firmware's temperature (mailbox tag
  0x00030006), with and without. The firmware can also lower the ARM clock
  (`arm_freq` in config.txt, or the mailbox's set clock rate).
- The Pi 5 (a real port):
  - Cortex-A76 has AES, PMULL and SHA2: the `CRYPTO` path of `PLAT=hz` applies.
  - A 3-pin UART connector of its own: the Debug Probe's JST cable fits it.
  - Ethernet is on the RP1, over PCIe: a Cadence GEM, a new driver and PCIe setup.
  - Other addresses; the firmware in the EEPROM (no `start4.elf`), a Pi 5 device tree.
  - The random number generator: is it the Pi 4's? To be checked.
  - The netboot rig and the serial-first, a-mark-a-step way carry over.
