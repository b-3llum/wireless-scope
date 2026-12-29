# Wireless Scope

The macOS front end for the UReCA study on **client-side detection of Evil Twin / Rogue Access Point
attacks**. Detection and analysis only — it never transmits, injects, deauths, or runs a rogue AP. The
shared detection logic lives in the `ws-core` crate (feature schema, hybrid decision rule, RAIM
position-consistency proof); this crate adds the live probe engine, the dataset writer, and the GUI.

## Run

```sh
cargo run --release        # or: cargo run   (debug)
```

## Collect tab — the research workflow

Builds the missing *client-side* dataset: what a normal device sees of an AP, over scan data plus
L3/L7 probes sent after associating.

1. Join (in macOS Wi-Fi) the network you want to characterise.
2. Set **Label** (Legit / Rogue-lab / Unknown), **Venue**, **SSID**, **Security**, and paste the
   **BSSID** if macOS hides it (grab it from the Cardputer Wi-Fi scan).
3. **▶ Run probe.** On a background thread it measures: gateway IP/MAC, DHCP DNS, public egress IP +
   ASN/org, leading private/CGNAT hop count, gateway/WAN RTT and jitter, DNS hijack (public name → a
   private address) and DNS wildcard (`.invalid` resolving), captive portal, and TLS validation to a
   pinned host. All of it is ordinary client traffic.
4. Read the verdict: **LEGIT / SUSPICIOUS / ROGUE**, a rogue-likelihood, and the per-finding evidence
   with plain-language reasons. `[sound]` findings are provable hard rules (TLS MITM, DNS rewriting) —
   a benign AP cannot cause them.
5. **💾 Save sample** → appends to `~/wireless-scope-data/samples.jsonl` (lossless) and
   `samples.csv` (flattened, for pandas / scikit-learn). Both are append-only and merge with the
   Android collector's output.

Probe targets (WAN anchor, control domain, pinned host) are editable under *probe targets*.

## Cardputer tabs (passive, receive-only)

Pick the Cardputer's serial port (`/dev/cu.usbmodem*`), **Connect** (run Pocket Claude, not Launcher's
USB-SD mode), then **Wi-Fi scan** / **BLE scan** or tick **auto Wi-Fi**. Shows signal bar, dBm, channel,
security, SSID, a 2.4 GHz channel-occupancy histogram, and BLE name/dBm.

## Notes

- Generating the *rogue* class is the operator's own authorized-lab task; this tool only observes.
- Talks the one-JSON-per-line protocol of Pocket Claude's USB channel (`status`, `wifiscan`, `blescan`).
- Opening the port clears DTR/RTS so it does not force the chip into its bootloader.
- Probes query `ipinfo.io`, `captive.apple.com`, `1.1.1.1` and your pinned host; no personal data is
  sent. A saved sample records your network's router/DNS details — scrub before sharing.
