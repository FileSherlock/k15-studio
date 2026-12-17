# To do

## k15-studio
- Write the card from the studio: list removable disks, confirm one, write it (Linux:
  UDisks asks for the password itself; Windows and macOS differ). No Raspberry Pi Imager.
- "Find my Pi": after a boot, look on the network for a machine answering `Server: k15`.
- Keep debugging out of the page: serial output, overlays and debug builds are for developers.

## k15-arm
- A `make` target for a debug image for the netboot rig (`DEBUG=1`, `dtoverlay=disable-bt`).
- The Pi 4, not yet seen: IPv6, the watchdog reset, a DHCP renewal, a day's uptime, the rates.
- The Pi 5 (a real port):
  - Cortex-A76 has AES, PMULL and SHA2: the `CRYPTO` path of `PLAT=hz` applies.
  - A 3-pin UART connector of its own: the Debug Probe's JST cable fits it.
  - Ethernet is on the RP1, over PCIe: a Cadence GEM, a new driver and PCIe setup.
  - Other addresses; the firmware in the EEPROM (no `start4.elf`), a Pi 5 device tree.
  - The random number generator: is it the Pi 4's? To be checked.
  - The netboot rig and the serial-first, a-mark-a-step way carry over.
