# Wireless Scope (Rust core + egui GUI)

> Part of the [**Wireless Scope suite**](https://github.com/b-3llum/wireless-scope-suite).

The reference implementation of the detection suite: a pure Rust detection core
(`ws-core`) and a desktop GUI (`app`, egui/eframe) for live collection and analysis.

- **`ws-core`** — platform-independent detection library: the sample **feature schema**,
  the **hybrid expert system** (hard rules such as TLS MITM / DNS hijack that force a
  Rogue verdict, plus a weighted soft score), and **RAIM** position-consistency. 15 tests.
- **`app`** — egui GUI: live serial readout (M5 Cardputer), the L3/L7 **probe engine**
  (gateway/ARP/DNS/TLS/traceroute/public-IP checks), the **dataset writer**
  (`~/wireless-scope-data/` → `samples.jsonl` + `samples.csv`), and the
  Collect / Wi-Fi / BLE / Graph / 3D / RAIM tabs.

Detection-only. It senses and runs ordinary client probes after joining a network; it
never transmits raw frames, deauths, or stands up a rogue AP.

## Build & run

```sh
cargo test        # ws-core unit tests
cargo run --release -p app
```

## Part of the Wireless Scope suite

Three client-side Evil Twin / Rogue AP detectors for the UReCA study (PSU), sharing one
append-only dataset (`~/wireless-scope-data/` — `samples.jsonl` + `samples.csv`) and one
detection core (feature schema + hybrid expert-system rules + RAIM), ported per platform
so their samples merge into one comparable dataset:

| Repo | What it is | `collector` |
|------|------------|-------------|
| **[wireless-scope](https://github.com/b-3llum/wireless-scope)** *(this repo)* | Rust core (`ws-core`) + egui GUI; live serial (Cardputer), probe engine, 2D/3D/graph/RAIM views | `mac` |
| [wireless-scope-mac](https://github.com/b-3llum/wireless-scope-mac) | Native macOS / SwiftUI; CoreWLAN live readout (real RSSI/channel/band with no permission) | `mac-swift` |
| [wifi-sentinel-android](https://github.com/b-3llum/wifi-sentinel-android) | Kotlin / Compose; unrooted phone (the real target) | `android` |
| [pocket-claude](https://github.com/b-3llum/pocket-claude) | M5 Cardputer firmware — companion device read over USB serial; also an on-device Claude chat client | — |

Schema and rules are kept in lockstep across the three detectors (same snake_case JSON keys, enum
wire values, and rule codes/weights/thresholds) so a verdict is identical whatever
collector produced the sample. Detection-only across the suite: no deauth, no
beacon/rogue-AP transmission.
