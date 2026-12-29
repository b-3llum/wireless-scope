//! The client-side feature schema.
//!
//! This is the project's first intended contribution: a record of what a
//! *client device* (unrooted phone or laptop) can actually observe about an
//! access point, over L2 scan data plus L3/L7 probes sent after associating.
//! Every field here is something a normal client can measure without monitor
//! mode and without transmitting on operator frequencies. The Android
//! collector mirrors this exact schema so the two front ends produce one
//! comparable dataset.
//!
//! Design note (per advisor steer, 2026-12-09): exact-twin PHY/MAC assumptions
//! do not hold in practice — a rogue AP need not clone the BSSID/OUI. The
//! discriminative signal lives at L3/L7: a rogue typically relays through a
//! phone/laptop hotspot, adding NAT hops, cellular routing, latency, and odd
//! DNS/DHCP/TLS behavior. So the schema is deliberately heavier on L3/L7.

use serde::{Deserialize, Serialize};

/// Ground-truth label for a collected sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    /// Known-good AP operated by the legitimate venue.
    Legit,
    /// Attacker-operated rogue AP / evil twin (generated in an authorized lab).
    Rogue,
    /// Collected in the wild without confirmed ground truth.
    Unknown,
}

/// Venue context — the "legitimate class" is per-venue (cafe/airport/...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Venue {
    Cafe,
    Airport,
    Hotel,
    Campus,
    Home,
    Other,
}

/// Wi-Fi security mode as a client sees it from scan results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    Open,
    Wep,
    Wpa2Psk,
    Wpa2Enterprise,
    Wpa3,
    Other,
}

impl Security {
    /// Rank for detecting a *downgrade* twin (same SSID, weaker security).
    /// Higher is stronger. Open is the classic evil-twin lure.
    pub fn strength(self) -> u8 {
        match self {
            Security::Open => 0,
            Security::Wep => 1,
            Security::Wpa2Psk => 2,
            Security::Wpa2Enterprise => 3,
            Security::Wpa3 => 4,
            Security::Other => 2,
        }
    }
}

/// L2 scan features — visible from Android `ScanResult` on an unrooted phone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanFeatures {
    pub ssid: String,
    /// Full BSSID, lowercase colon-separated, e.g. "a4:2b:b0:11:22:33".
    pub bssid: String,
    pub rssi_dbm: i32,
    pub frequency_mhz: u32,
    pub security: Security,
    /// Beacon interval in TU if the platform exposes it (Android R+ sometimes).
    pub beacon_interval: Option<u32>,
    /// How many distinct BSSIDs advertise this same SSID right now.
    pub siblings_same_ssid: u32,
    /// Times this exact BSSID has been seen across the rolling history.
    pub times_seen: u32,
}

impl ScanFeatures {
    /// Vendor OUI (first 3 octets) as a lowercase "aa:bb:cc" string, or None
    /// if the BSSID is malformed or locally-administered (randomized MAC).
    pub fn oui(&self) -> Option<String> {
        let parts: Vec<&str> = self.bssid.split(':').collect();
        if parts.len() != 6 {
            return None;
        }
        Some(format!("{}:{}:{}", parts[0], parts[1], parts[2]).to_lowercase())
    }

    /// True if the first octet has the locally-administered bit set — a common
    /// marker of a software AP (hostapd default, phone hotspot) rather than a
    /// hardware vendor NIC.
    pub fn locally_administered(&self) -> Option<bool> {
        let first = self.bssid.split(':').next()?;
        let byte = u8::from_str_radix(first, 16).ok()?;
        Some(byte & 0x02 != 0)
    }

    /// 2.4 GHz vs 5/6 GHz, derived from frequency.
    pub fn band_ghz(&self) -> f32 {
        match self.frequency_mhz {
            2400..=2500 => 2.4,
            4900..=5900 => 5.0,
            5925..=7125 => 6.0,
            _ => 0.0,
        }
    }
}

/// L3/L7 probe features — measured after associating, as ordinary client
/// traffic. All of these are non-transmitting (no raw-frame injection); they
/// are the kind of packets any app on the network sends.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ProbeFeatures {
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    /// DNS servers handed out by DHCP.
    pub dhcp_dns: Vec<String>,
    /// Public egress IP as seen by an external echo (reveals cellular vs fixed).
    pub public_ip: Option<String>,
    /// ASN/org of the public IP, if resolved. A mobile-carrier ASN behind a
    /// "cafe" network is a strong relayed-rogue signal.
    pub public_asn_org: Option<String>,
    /// Hop count to a fixed WAN anchor (e.g. 1.1.1.1), from TTL/traceroute.
    /// A relayed rogue adds hops versus a direct venue uplink.
    pub wan_hops: Option<u32>,
    /// Round-trip time to the gateway, milliseconds (median).
    pub rtt_gateway_ms: Option<f32>,
    /// Round-trip time to a fixed WAN anchor, milliseconds (median).
    pub rtt_wan_ms: Option<f32>,
    /// RTT jitter (IQR or stdev) to the WAN anchor, milliseconds.
    pub rtt_wan_jitter_ms: Option<f32>,
    /// A control domain resolved locally vs via DoH disagree (not a known CDN).
    pub dns_hijack: Option<bool>,
    /// A guaranteed-nonexistent domain resolves to a routable address.
    pub dns_wildcard: Option<bool>,
    /// A captive portal intercepted the connectivity check.
    pub captive_portal: Option<bool>,
    /// TLS to a pinned host failed to validate to a public root, or the leaf
    /// fingerprint differs from the known-good pin → on-path TLS termination.
    pub tls_mitm: Option<bool>,
}

/// One labeled observation = scan features + probe features + context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    /// Unix seconds.
    pub timestamp: i64,
    /// Which collector produced it ("mac", "android", "cardputer").
    pub collector: String,
    pub label: Label,
    pub venue: Venue,
    pub scan: ScanFeatures,
    pub probe: ProbeFeatures,
    /// Optional GPS for position-consistency / per-session grouping.
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(bssid: &str) -> ScanFeatures {
        ScanFeatures {
            ssid: "Cafe_Free".into(),
            bssid: bssid.into(),
            rssi_dbm: -55,
            frequency_mhz: 2437,
            security: Security::Open,
            beacon_interval: Some(100),
            siblings_same_ssid: 1,
            times_seen: 3,
        }
    }

    #[test]
    fn oui_extraction() {
        assert_eq!(scan("A4:2B:B0:11:22:33").oui().unwrap(), "a4:2b:b0");
        assert_eq!(scan("not-a-mac").oui(), None);
    }

    #[test]
    fn locally_administered_bit() {
        // 0x02 set on first octet → software AP marker.
        assert_eq!(scan("02:11:22:aa:bb:cc").locally_administered(), Some(true));
        assert_eq!(scan("a4:2b:b0:11:22:33").locally_administered(), Some(false));
    }

    #[test]
    fn band_from_frequency() {
        assert_eq!(scan("a4:2b:b0:11:22:33").band_ghz(), 2.4);
        let mut s = scan("a4:2b:b0:11:22:33");
        s.frequency_mhz = 5180;
        assert_eq!(s.band_ghz(), 5.0);
        s.frequency_mhz = 5955;
        assert_eq!(s.band_ghz(), 6.0);
    }

    #[test]
    fn security_downgrade_ordering() {
        assert!(Security::Wpa3.strength() > Security::Wpa2Psk.strength());
        assert!(Security::Wpa2Psk.strength() > Security::Open.strength());
    }

    #[test]
    fn sample_roundtrips_through_json() {
        let s = Sample {
            timestamp: 1_700_000_000,
            collector: "mac".into(),
            label: Label::Rogue,
            venue: Venue::Cafe,
            scan: scan("02:11:22:aa:bb:cc"),
            probe: ProbeFeatures { tls_mitm: Some(true), ..Default::default() },
            lat: None,
            lon: None,
        };
        let json = serde_json::to_string(&s).unwrap();
        let back: Sample = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
    }
}
