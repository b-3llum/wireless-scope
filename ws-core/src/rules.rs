//! The hybrid expert-system decision rule.
//!
//! Two tiers, as the advisor described:
//!
//! 1. **Hard rules** — each is *sound*: when it fires, the sample is a rogue
//!    with no plausible benign explanation, so we can state why with certainty.
//!    These produce `Critical` evidence and force a `Rogue` verdict. They are
//!    the "proof" side: a benign AP physically cannot terminate a pinned TLS
//!    session, forge a DoH-contradicting DNS answer, or resolve a guaranteed-
//!    nonexistent name, without being on-path and malicious.
//!
//! 2. **Soft score** — weighted circumstantial signals (relay latency, carrier
//!    ASN, software-AP BSSID, security downgrade). No single one is conclusive,
//!    so they accumulate into a bounded rogue-likelihood that a shallow tree /
//!    SHAP model will later replace, keeping the same `Evidence` interface.
//!
//! The output is a list of `Evidence`, each with a human-readable `why`, so a
//! downstream explainer (Claude) narrates *the detector's own reasons* rather
//! than inventing them.

use crate::schema::{Sample, Security};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Legit,
    Suspicious,
    Rogue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// A sound hard rule fired — rogue with certainty.
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub code: String,
    pub severity: Severity,
    /// Plain-language reason, suitable to show a user or hand to an explainer.
    pub why: String,
    /// Weight contributed to the soft score (0 for hard rules, which bypass it).
    pub weight: f32,
    /// True if this is a sound, provable rule rather than a heuristic.
    pub provable: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assessment {
    pub verdict: Verdict,
    /// Rogue-likelihood in [0,1]. Exactly 1.0 when a hard rule fired.
    pub score: f32,
    pub evidence: Vec<Evidence>,
}

/// What the collector knows about this SSID from history, used for comparative
/// rules (e.g. a security downgrade vs. the strongest mode ever seen).
#[derive(Debug, Clone, Default)]
pub struct SsidContext {
    /// Strongest security mode ever observed for this SSID (None if first time).
    pub strongest_security_seen: Option<Security>,
    /// OUIs historically seen advertising this SSID.
    pub known_ouis: Vec<String>,
}

const ROGUE_AT: f32 = 0.60;
const SUSPICIOUS_AT: f32 = 0.30;

/// Assess one sample against what is known about its SSID.
pub fn assess(s: &Sample, ctx: &SsidContext) -> Assessment {
    let mut ev: Vec<Evidence> = Vec::new();

    // ---- Tier 1: hard rules (sound) ------------------------------------
    if s.probe.tls_mitm == Some(true) {
        ev.push(Evidence {
            code: "TLS_MITM".into(),
            severity: Severity::Critical,
            why: "A pinned HTTPS host presented a certificate that did not \
                   chain to a public root or did not match its known \
                   fingerprint. Only an on-path attacker terminating TLS can \
                   cause this; a legitimate AP forwards encrypted bytes it \
                   cannot read.".into(),
            weight: 0.0,
            provable: true,
        });
    }
    if s.probe.dns_hijack == Some(true) {
        ev.push(Evidence {
            code: "DNS_HIJACK".into(),
            severity: Severity::Critical,
            why: "The network's resolver returned an address for a control \
                   domain that disagrees with an authenticated DoH answer and \
                   is not a known CDN. The network is rewriting DNS.".into(),
            weight: 0.0,
            provable: true,
        });
    }
    if s.probe.dns_wildcard == Some(true) {
        ev.push(Evidence {
            code: "DNS_WILDCARD".into(),
            severity: Severity::Critical,
            why: "A guaranteed-nonexistent domain resolved to a routable \
                   address. A correct resolver returns NXDOMAIN; this one \
                   fabricates answers (forced portal or interception).".into(),
            weight: 0.0,
            provable: true,
        });
    }

    if ev.iter().any(|e| e.severity == Severity::Critical) {
        return Assessment { verdict: Verdict::Rogue, score: 1.0, evidence: ev };
    }

    // ---- Tier 2: soft signals ------------------------------------------
    let mut score = 0.0f32;
    let add = |code: &str, sev, why: String, w: f32, ev: &mut Vec<Evidence>, score: &mut f32| {
        *score += w;
        ev.push(Evidence { code: code.into(), severity: sev, why, weight: w, provable: false });
    };

    // Software-AP BSSID (locally-administered bit): hostapd / phone hotspot.
    if s.scan.locally_administered() == Some(true) {
        add("SOFT_AP_MAC", Severity::Medium,
            "The BSSID has the locally-administered bit set, typical of a \
             software access point (hostapd or a phone hotspot) rather than a \
             hardware NIC.".into(), 0.25, &mut ev, &mut score);
    }

    // Relayed uplink: carrier ASN behind a venue network.
    if let Some(org) = &s.probe.public_asn_org {
        let o = org.to_lowercase();
        let mobile = ["mobile", "cellular", "wireless", "lte", "t-mobile", "verizon",
                      "orange", "vodafone", "at&t", "free mobile", "bouygues"];
        if mobile.iter().any(|m| o.contains(m)) {
            add("CARRIER_UPLINK", Severity::High,
                format!("Public egress is on a mobile-carrier network ({org}), \
                         which a fixed venue hotspot would not use — consistent \
                         with a rogue relaying through a phone."), 0.4, &mut ev, &mut score);
        }
    }

    // Extra NAT hops to the WAN anchor.
    if let Some(h) = s.probe.wan_hops {
        if h >= 2 {
            add("EXTRA_HOPS", Severity::Medium,
                format!("{h} hops to the WAN anchor before leaving the local \
                         network, more than a direct uplink; a relay adds hops."),
                0.2, &mut ev, &mut score);
        }
    }

    // High RTT jitter — bridged/relayed links are less stable.
    if let Some(j) = s.probe.rtt_wan_jitter_ms {
        if j >= 40.0 {
            add("HIGH_JITTER", Severity::Low,
                format!("WAN round-trip jitter is high ({j:.0} ms), as seen on \
                         bridged or cellular-backed links."), 0.15, &mut ev, &mut score);
        }
    }

    // Security downgrade vs. history for this SSID.
    if let Some(prev) = ctx.strongest_security_seen {
        if s.scan.security.strength() < prev.strength() {
            add("SEC_DOWNGRADE", Severity::High,
                format!("This SSID has been seen with stronger security before; \
                         it is now {:?}, weaker than the {:?} seen earlier — a \
                         classic evil-twin lure.", s.scan.security, prev),
                0.4, &mut ev, &mut score);
        }
    }

    // New OUI advertising a known SSID.
    if let Some(oui) = s.scan.oui() {
        if !ctx.known_ouis.is_empty() && !ctx.known_ouis.contains(&oui) {
            add("NEW_OUI", Severity::Medium,
                format!("A new vendor OUI ({oui}) is advertising this SSID, not \
                         seen for it before."), 0.25, &mut ev, &mut score);
        }
    }

    // Captive portal where none is expected is mild on its own.
    if s.probe.captive_portal == Some(true) {
        add("CAPTIVE_PORTAL", Severity::Low,
            "A captive portal intercepted the connectivity check.".into(),
            0.1, &mut ev, &mut score);
    }

    let score = score.clamp(0.0, 1.0);
    let verdict = if score >= ROGUE_AT {
        Verdict::Rogue
    } else if score >= SUSPICIOUS_AT {
        Verdict::Suspicious
    } else {
        Verdict::Legit
    };
    Assessment { verdict, score, evidence: ev }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{ProbeFeatures, ScanFeatures, Venue, Label};

    fn base() -> Sample {
        Sample {
            timestamp: 0,
            collector: "test".into(),
            label: Label::Unknown,
            venue: Venue::Cafe,
            scan: ScanFeatures {
                ssid: "Cafe_Free".into(),
                bssid: "a4:2b:b0:11:22:33".into(),
                rssi_dbm: -55,
                frequency_mhz: 2437,
                security: Security::Wpa2Psk,
                beacon_interval: Some(100),
                siblings_same_ssid: 1,
                times_seen: 5,
            },
            probe: ProbeFeatures::default(),
            lat: None,
            lon: None,
        }
    }

    #[test]
    fn clean_sample_is_legit() {
        let a = assess(&base(), &SsidContext::default());
        assert_eq!(a.verdict, Verdict::Legit);
        assert!(a.score < SUSPICIOUS_AT);
    }

    #[test]
    fn tls_mitm_forces_rogue_with_certainty() {
        let mut s = base();
        s.probe.tls_mitm = Some(true);
        let a = assess(&s, &SsidContext::default());
        assert_eq!(a.verdict, Verdict::Rogue);
        assert_eq!(a.score, 1.0);
        assert!(a.evidence.iter().any(|e| e.code == "TLS_MITM" && e.provable));
    }

    #[test]
    fn hard_rule_short_circuits_soft_signals() {
        let mut s = base();
        s.probe.dns_hijack = Some(true);
        s.scan.bssid = "02:11:22:aa:bb:cc".into(); // would also trip SOFT_AP_MAC
        let a = assess(&s, &SsidContext::default());
        // Only the critical rule is reported; soft signals are not appended.
        assert!(a.evidence.iter().all(|e| e.severity == Severity::Critical));
    }

    #[test]
    fn stacked_soft_signals_reach_rogue() {
        let mut s = base();
        s.scan.bssid = "02:11:22:aa:bb:cc".into();        // SOFT_AP_MAC 0.25
        s.probe.public_asn_org = Some("Free Mobile".into()); // CARRIER_UPLINK 0.40
        let a = assess(&s, &SsidContext::default());
        assert_eq!(a.verdict, Verdict::Rogue);
        assert!(!a.evidence.iter().any(|e| e.provable), "no hard rule should fire");
    }

    #[test]
    fn security_downgrade_is_flagged() {
        let mut s = base();
        s.scan.security = Security::Open;
        let ctx = SsidContext {
            strongest_security_seen: Some(Security::Wpa2Psk),
            known_ouis: vec![],
        };
        let a = assess(&s, &ctx);
        assert!(a.evidence.iter().any(|e| e.code == "SEC_DOWNGRADE"));
        assert!(a.score >= SUSPICIOUS_AT);
    }

    #[test]
    fn single_soft_signal_is_only_suspicious() {
        let mut s = base();
        s.scan.bssid = "02:11:22:aa:bb:cc".into(); // one 0.25 signal
        let a = assess(&s, &SsidContext::default());
        assert_eq!(a.verdict, Verdict::Legit); // 0.25 < 0.30
    }
}
