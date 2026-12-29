//! Live client-side L3/L7 probe engine (macOS).
//!
//! Runs the ordinary-client measurements the research needs against whatever
//! network this Mac is currently joined to, and fills a `ws_core::ProbeFeatures`.
//! Everything here is traffic any app sends — DNS lookups, pings, an HTTPS
//! fetch. Nothing transmits raw frames or injects; this is detection-only.
//!
//! No extra crates: each sub-probe shells out to a tool present on a stock
//! macOS (`route`, `arp`, `scutil`, `ping`, `traceroute`, `dig`/`dscacheutil`,
//! `curl`, `networksetup`, `system_profiler`) with its own short timeout.

use std::process::Command;
use ws_core::{ProbeFeatures, ScanFeatures, Security};

/// What to probe against. Defaults are stable, neutral anchors.
#[derive(Clone)]
pub struct ProbeConfig {
    /// Fixed WAN host for latency and hop counting.
    pub wan_anchor: String,
    /// Public hostname used for the DNS-tampering check.
    pub control_domain: String,
    /// HTTPS host whose certificate must validate to a public root.
    pub pinned_host: String,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        ProbeConfig {
            wan_anchor: "1.1.1.1".into(),
            control_domain: "www.wikipedia.org".into(),
            pinned_host: "example.com".into(),
        }
    }
}

/// Run `cmd args...`, return stdout as a String, or None on failure/non-zero.
fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if !out.status.success() {
        // curl uses exit codes meaningfully; callers that care read them via run_code.
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Run a command and return (exit_code, stdout). exit_code is 1000 if spawn failed.
fn run_code(cmd: &str, args: &[&str]) -> (i32, String) {
    match Command::new(cmd).args(args).output() {
        Ok(o) => (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned()),
        Err(_) => (1000, String::new()),
    }
}

fn is_private_v4(ip: &str) -> bool {
    let o: Vec<u8> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
    if o.len() != 4 {
        return false;
    }
    match (o[0], o[1]) {
        (10, _) => true,
        (127, _) => true,
        (0, _) => true,
        (169, 254) => true,
        (192, 168) => true,
        (172, b) if (16..=31).contains(&b) => true,
        (100, b) if (64..=127).contains(&b) => true, // CGNAT 100.64/10
        _ => false,
    }
}

/// Default gateway IPv4 from the routing table.
fn gateway_ip() -> Option<String> {
    let out = run("route", &["-n", "get", "default"])?;
    for line in out.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("gateway:") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

/// Gateway MAC from the ARP table (after a ping has populated it).
fn gateway_mac(gw: &str) -> Option<String> {
    let out = run("arp", &["-n", gw])?;
    // e.g. "? (192.168.1.1) at a4:2b:b0:11:22:33 on en0 ifscope [ethernet]"
    for tok in out.split_whitespace() {
        if tok.matches(':').count() == 5 && tok.len() >= 11 {
            return Some(tok.to_lowercase());
        }
    }
    None
}

/// DNS servers the system is currently using (first few from scutil).
fn dhcp_dns() -> Vec<String> {
    let mut v = Vec::new();
    if let Some(out) = run("scutil", &["--dns"]) {
        for line in out.lines() {
            let l = line.trim();
            if let Some(rest) = l.strip_prefix("nameserver[") {
                if let Some(idx) = rest.find(']') {
                    let ip = rest[idx + 1..].trim_start_matches(" :").trim();
                    if !ip.is_empty() && !v.contains(&ip.to_string()) {
                        v.push(ip.to_string());
                    }
                }
            }
        }
    }
    v.truncate(4);
    v
}

/// (public_ip, asn_org) via a plain HTTPS GET. No personal data is sent.
fn public_ip_asn() -> (Option<String>, Option<String>) {
    // ipinfo.io/json returns {"ip":"...","org":"AS3215 Orange ...", ...}
    let out = match run("curl", &["-s", "--max-time", "8", "https://ipinfo.io/json"]) {
        Some(o) => o,
        None => return (None, None),
    };
    let ip = json_str(&out, "ip");
    let org = json_str(&out, "org");
    (ip, org)
}

/// Minimal flat-JSON string-field extractor (avoids a serde dep here).
fn json_str(s: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let i = s.find(&pat)? + pat.len();
    let rest = &s[i..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let after = after.strip_prefix('"')?;
    let end = after.find('"')?;
    Some(after[..end].to_string())
}

/// Count leading RFC1918/CGNAT hops before the path reaches a public address.
/// A direct venue uplink shows ~1 private hop (the gateway); a rogue relaying
/// through a phone/laptop hotspot adds more NAT layers.
fn leading_private_hops(anchor: &str) -> Option<u32> {
    let out = run("traceroute", &["-n", "-w", "1", "-q", "1", "-m", "8", anchor])?;
    let mut hops = 0u32;
    for line in out.lines() {
        // "  1  192.168.1.1  1.234 ms"
        let mut it = line.split_whitespace();
        let first = it.next().unwrap_or("");
        if first.parse::<u32>().is_err() {
            continue; // header or blank
        }
        let ip = it.next().unwrap_or("*");
        if ip == "*" {
            break;
        }
        if is_private_v4(ip) {
            hops += 1;
        } else {
            break; // first public hop: stop counting
        }
    }
    Some(hops)
}

/// (median_rtt_ms, stddev_ms) from `ping -c 5`.
fn ping_rtt(host: &str) -> (Option<f32>, Option<f32>) {
    let out = match run("ping", &["-c", "5", "-t", "6", host]) {
        Some(o) => o,
        None => return (None, None),
    };
    // "round-trip min/avg/max/stddev = 1.1/2.2/3.3/0.4 ms"
    for line in out.lines() {
        if let Some(idx) = line.find('=') {
            if line.contains("min/avg/max") {
                let nums: Vec<f32> = line[idx + 1..]
                    .split(|c| c == '/' || c == ' ')
                    .filter_map(|t| t.trim().parse().ok())
                    .collect();
                if nums.len() >= 4 {
                    return (Some(nums[1]), Some(nums[3]));
                }
            }
        }
    }
    (None, None)
}

/// Resolve a name to IPv4 addresses using the system resolver (the network's
/// DNS), via dig if present else dscacheutil.
fn resolve_local(name: &str) -> Vec<String> {
    if let Some(out) = run("dig", &["+short", "+time=2", "+tries=1", "A", name]) {
        return out.lines().filter(|l| l.split('.').count() == 4).map(|s| s.trim().to_string()).collect();
    }
    let mut v = Vec::new();
    if let Some(out) = run("dscacheutil", &["-q", "host", "-a", "name", name]) {
        for line in out.lines() {
            if let Some(rest) = line.trim().strip_prefix("ip_address:") {
                v.push(rest.trim().to_string());
            }
        }
    }
    v
}

/// DNS tampering check. Sound (no benign false positive):
/// * a public hostname resolving to a private/bogon address, or
/// * a guaranteed-nonexistent `.invalid` name resolving at all,
/// is unambiguous local DNS rewriting.
fn dns_checks(control_domain: &str) -> (Option<bool>, Option<bool>) {
    let local = resolve_local(control_domain);
    let hijack = if local.is_empty() {
        None
    } else {
        Some(local.iter().any(|ip| is_private_v4(ip)))
    };
    // A name under the reserved .invalid TLD must never resolve.
    let rnd = format!("nx-{}.invalid", std::process::id());
    let wild = resolve_local(&rnd);
    let wildcard = Some(!wild.is_empty());
    (hijack, wildcard)
}

/// Captive portal check against Apple's connectivity endpoint (expects the body
/// to be exactly the success page; anything else means interception).
fn captive_portal() -> Option<bool> {
    let out = run("curl", &["-s", "--max-time", "6", "http://captive.apple.com/hotspot-detect.html"])?;
    Some(!out.contains("<BODY>Success</BODY>") && !out.contains("Success"))
}

/// TLS MITM check: validate a pinned host's certificate chain to a public root.
/// curl exit 60 == certificate problem → an on-path entity terminated TLS.
fn tls_mitm(host: &str) -> Option<bool> {
    let url = format!("https://{host}/");
    let (code, _) = run_code("curl", &["-sS", "--max-time", "8", "-o", "/dev/null", &url]);
    match code {
        0 => Some(false),  // validated cleanly
        60 => Some(true),  // SSL certificate problem
        _ => None,         // inconclusive (timeout, DNS, no route)
    }
}

/// Run every sub-probe best-effort. Returns the features plus a human log of
/// what ran, for the UI.
pub fn collect(cfg: &ProbeConfig) -> (ProbeFeatures, Vec<String>) {
    let mut log = Vec::new();
    let mut f = ProbeFeatures::default();

    f.gateway_ip = gateway_ip();
    log.push(format!("gateway: {}", f.gateway_ip.clone().unwrap_or_else(|| "?".into())));

    // Prime ARP with a quick ping, then read the MAC.
    if let Some(gw) = f.gateway_ip.clone() {
        let (r, j) = ping_rtt(&gw);
        f.rtt_gateway_ms = r;
        let _ = j;
        f.gateway_mac = gateway_mac(&gw);
        log.push(format!(
            "gateway mac: {} · rtt {} ms",
            f.gateway_mac.clone().unwrap_or_else(|| "?".into()),
            f.rtt_gateway_ms.map(|v| format!("{v:.1}")).unwrap_or_else(|| "?".into())
        ));
    }

    f.dhcp_dns = dhcp_dns();
    log.push(format!("dns servers: {}", f.dhcp_dns.join(", ")));

    let (ip, org) = public_ip_asn();
    f.public_ip = ip;
    f.public_asn_org = org;
    log.push(format!(
        "egress: {} · {}",
        f.public_ip.clone().unwrap_or_else(|| "?".into()),
        f.public_asn_org.clone().unwrap_or_else(|| "?".into())
    ));

    f.wan_hops = leading_private_hops(&cfg.wan_anchor);
    log.push(format!("private hops to {}: {}", cfg.wan_anchor,
        f.wan_hops.map(|h| h.to_string()).unwrap_or_else(|| "?".into())));

    let (r, j) = ping_rtt(&cfg.wan_anchor);
    f.rtt_wan_ms = r;
    f.rtt_wan_jitter_ms = j;
    log.push(format!("wan rtt: {} ms · jitter {} ms",
        f.rtt_wan_ms.map(|v| format!("{v:.1}")).unwrap_or_else(|| "?".into()),
        f.rtt_wan_jitter_ms.map(|v| format!("{v:.1}")).unwrap_or_else(|| "?".into())));

    let (hij, wild) = dns_checks(&cfg.control_domain);
    f.dns_hijack = hij;
    f.dns_wildcard = wild;
    log.push(format!("dns hijack: {:?} · wildcard: {:?}", f.dns_hijack, f.dns_wildcard));

    f.captive_portal = captive_portal();
    log.push(format!("captive portal: {:?}", f.captive_portal));

    f.tls_mitm = tls_mitm(&cfg.pinned_host);
    log.push(format!("tls mitm ({}): {:?}", cfg.pinned_host, f.tls_mitm));

    (f, log)
}

/// Best-effort read of the currently-joined Wi-Fi network for the scan half of
/// a sample. macOS restricts BSSID/RSSI without privileges, so these are
/// Options the UI can let the user complete by hand (e.g. from the Cardputer).
pub fn current_wifi() -> ScanFeatures {
    let ssid = wifi_ssid().unwrap_or_default();
    let (bssid, rssi, chan_mhz, secured) = airport_info();
    ScanFeatures {
        ssid,
        bssid: bssid.unwrap_or_default(),
        rssi_dbm: rssi.unwrap_or(0),
        frequency_mhz: chan_mhz.unwrap_or(0),
        security: if secured { Security::Wpa2Psk } else { Security::Open },
        beacon_interval: None,
        siblings_same_ssid: 1,
        times_seen: 1,
    }
}

fn wifi_device() -> String {
    if let Some(out) = run("networksetup", &["-listallhardwareports"]) {
        let mut wifi_next = false;
        for line in out.lines() {
            if line.contains("Wi-Fi") || line.contains("AirPort") {
                wifi_next = true;
            } else if wifi_next {
                if let Some(dev) = line.trim().strip_prefix("Device:") {
                    return dev.trim().to_string();
                }
            }
        }
    }
    "en0".into()
}

fn wifi_ssid() -> Option<String> {
    let dev = wifi_device();
    let out = run("networksetup", &["-getairportnetwork", &dev])?;
    // "Current Wi-Fi Network: MySSID"
    out.split_once(':').map(|(_, v)| v.trim().to_string()).filter(|s| !s.is_empty())
}

/// (bssid, rssi_dbm, frequency_mhz, secured) from system_profiler, best-effort.
fn airport_info() -> (Option<String>, Option<i32>, Option<u32>, bool) {
    let out = match run("system_profiler", &["SPAirPortDataType"]) {
        Some(o) => o,
        None => return (None, None, None, false),
    };
    let mut bssid = None;
    let mut rssi = None;
    let mut chan_mhz = None;
    let mut secured = false;
    // Parse within the "Current Network Information:" block.
    let mut in_current = false;
    for line in out.lines() {
        let l = line.trim();
        if l.ends_with("Current Network Information:") {
            in_current = true;
            continue;
        }
        if in_current {
            if let Some(v) = l.strip_prefix("BSSID:") {
                bssid = Some(v.trim().to_lowercase());
            } else if let Some(v) = l.strip_prefix("Signal / Noise:") {
                // "-55 dBm / -90 dBm"
                rssi = v.split("dBm").next().and_then(|s| s.trim().parse().ok());
            } else if let Some(v) = l.strip_prefix("Channel:") {
                // "6 (2GHz, 20MHz)" or "36 (5GHz, 80MHz)"
                let band5 = v.contains("5GHz") || v.contains("6GHz");
                let ch: Option<u32> = v.split_whitespace().next().and_then(|s| s.parse().ok());
                chan_mhz = ch.map(|c| if band5 { 5000 + c * 5 } else { 2407 + c * 5 });
            } else if let Some(v) = l.strip_prefix("Security:") {
                secured = !v.to_lowercase().contains("none") && !v.to_lowercase().contains("open");
            }
        }
    }
    (bssid, rssi, chan_mhz, secured)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_v4_ranges() {
        assert!(is_private_v4("192.168.1.1"));
        assert!(is_private_v4("10.0.0.5"));
        assert!(is_private_v4("172.20.3.4"));
        assert!(is_private_v4("100.70.0.1")); // CGNAT
        assert!(!is_private_v4("8.8.8.8"));
        assert!(!is_private_v4("172.32.0.1"));
        assert!(!is_private_v4("nonsense"));
    }

    #[test]
    fn flat_json_extract() {
        let s = r#"{"ip":"1.2.3.4","org":"AS3215 Orange SA","city":"Paris"}"#;
        assert_eq!(json_str(s, "ip").as_deref(), Some("1.2.3.4"));
        assert_eq!(json_str(s, "org").as_deref(), Some("AS3215 Orange SA"));
        assert_eq!(json_str(s, "missing"), None);
    }
}
