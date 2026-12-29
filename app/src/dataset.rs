//! Dataset writer.
//!
//! Appends each labeled observation two ways:
//! * `samples.jsonl` — one JSON object per line, the full nested `Sample`
//!   (lossless; the canonical record, and what the Android collector also
//!   writes so the two merge).
//! * `samples.csv` — a flattened row per sample for quick loading into
//!   pandas / scikit-learn when training the baseline models.
//!
//! Both are append-only; the CSV header is written once when the file is new.

use std::fs::{create_dir_all, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use ws_core::{Assessment, Sample};

pub struct Dataset {
    dir: PathBuf,
}

const CSV_HEADER: &str = "timestamp,collector,label,venue,ssid,bssid,oui,locally_admin,\
rssi_dbm,frequency_mhz,band_ghz,security,siblings_same_ssid,times_seen,\
gateway_ip,gateway_mac,dhcp_dns,public_ip,public_asn_org,wan_hops,\
rtt_gateway_ms,rtt_wan_ms,rtt_wan_jitter_ms,dns_hijack,dns_wildcard,captive_portal,tls_mitm,\
verdict,score,evidence_codes";

impl Dataset {
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Dataset { dir: dir.as_ref().to_path_buf() }
    }

    /// Default location under the user's home: ~/wireless-scope-data/.
    pub fn default_dir() -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join("wireless-scope-data")
    }

    pub fn jsonl_path(&self) -> PathBuf {
        self.dir.join("samples.jsonl")
    }
    pub fn csv_path(&self) -> PathBuf {
        self.dir.join("samples.csv")
    }

    /// Load every saved sample back from the JSONL file (for the analysis
    /// views). Malformed lines are skipped.
    pub fn load(&self) -> Vec<Sample> {
        match std::fs::File::open(self.jsonl_path()) {
            Ok(f) => BufReader::new(f)
                .lines()
                .map_while(Result::ok)
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str::<Sample>(&l).ok())
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Count lines already in the JSONL file (samples collected so far).
    pub fn count(&self) -> usize {
        match std::fs::File::open(self.jsonl_path()) {
            Ok(f) => BufReader::new(f).lines().map_while(Result::ok).filter(|l| !l.trim().is_empty()).count(),
            Err(_) => 0,
        }
    }

    /// Append one sample + its assessment. Creates the directory and CSV header
    /// on first use. Returns the new total count or an error string.
    pub fn append(&self, s: &Sample, a: &Assessment) -> Result<usize, String> {
        create_dir_all(&self.dir).map_err(|e| e.to_string())?;

        let line = serde_json::to_string(s).map_err(|e| e.to_string())?;
        let mut jf = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.jsonl_path())
            .map_err(|e| e.to_string())?;
        writeln!(jf, "{line}").map_err(|e| e.to_string())?;

        let csv_new = !self.csv_path().exists();
        let mut cf = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.csv_path())
            .map_err(|e| e.to_string())?;
        if csv_new {
            writeln!(cf, "{CSV_HEADER}").map_err(|e| e.to_string())?;
        }
        writeln!(cf, "{}", csv_row(s, a)).map_err(|e| e.to_string())?;

        Ok(self.count())
    }
}

fn ob<T: std::fmt::Display>(o: &Option<T>) -> String {
    o.as_ref().map(|v| v.to_string()).unwrap_or_default()
}
fn obool(o: &Option<bool>) -> String {
    match o {
        Some(true) => "1".into(),
        Some(false) => "0".into(),
        None => String::new(),
    }
}
/// Quote a CSV field if it holds a comma or quote.
fn q(s: &str) -> String {
    if s.contains(',') || s.contains('"') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn csv_row(s: &Sample, a: &Assessment) -> String {
    let sc = &s.scan;
    let p = &s.probe;
    let codes = a.evidence.iter().map(|e| e.code.as_str()).collect::<Vec<_>>().join("|");
    let fields = [
        s.timestamp.to_string(),
        q(&s.collector),
        format!("{:?}", s.label).to_lowercase(),
        format!("{:?}", s.venue).to_lowercase(),
        q(&sc.ssid),
        q(&sc.bssid),
        q(&sc.oui().unwrap_or_default()),
        obool(&sc.locally_administered()),
        sc.rssi_dbm.to_string(),
        sc.frequency_mhz.to_string(),
        format!("{:.1}", sc.band_ghz()),
        format!("{:?}", sc.security).to_lowercase(),
        sc.siblings_same_ssid.to_string(),
        sc.times_seen.to_string(),
        q(&ob(&p.gateway_ip)),
        q(&ob(&p.gateway_mac)),
        q(&p.dhcp_dns.join("|")),
        q(&ob(&p.public_ip)),
        q(&ob(&p.public_asn_org)),
        ob(&p.wan_hops),
        ob(&p.rtt_gateway_ms),
        ob(&p.rtt_wan_ms),
        ob(&p.rtt_wan_jitter_ms),
        obool(&p.dns_hijack),
        obool(&p.dns_wildcard),
        obool(&p.captive_portal),
        obool(&p.tls_mitm),
        format!("{:?}", a.verdict).to_lowercase(),
        format!("{:.3}", a.score),
        q(&codes),
    ];
    fields.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ws_core::{assess, Label, ProbeFeatures, ScanFeatures, Security, SsidContext, Venue};

    fn sample() -> Sample {
        Sample {
            timestamp: 1_700_000_000,
            collector: "mac".into(),
            label: Label::Rogue,
            venue: Venue::Cafe,
            scan: ScanFeatures {
                ssid: "Cafe, Free".into(), // has a comma → must be quoted
                bssid: "02:11:22:aa:bb:cc".into(),
                rssi_dbm: -60,
                frequency_mhz: 2437,
                security: Security::Open,
                beacon_interval: None,
                siblings_same_ssid: 2,
                times_seen: 1,
            },
            probe: ProbeFeatures { tls_mitm: Some(true), ..Default::default() },
            lat: None,
            lon: None,
        }
    }

    #[test]
    fn append_writes_both_files_and_counts() {
        let tmp = std::env::temp_dir().join(format!("ws-ds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let ds = Dataset::new(&tmp);
        assert_eq!(ds.count(), 0);

        let s = sample();
        let a = assess(&s, &SsidContext::default());
        let n = ds.append(&s, &a).unwrap();
        assert_eq!(n, 1);
        ds.append(&s, &a).unwrap();
        assert_eq!(ds.count(), 2);

        let csv = std::fs::read_to_string(ds.csv_path()).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 3); // header + 2 rows
        assert!(lines[0].starts_with("timestamp,collector"));
        assert!(lines[1].contains("\"Cafe, Free\""), "comma field not quoted: {}", lines[1]);
        assert!(lines[1].contains("rogue"));
        assert!(lines[1].contains("TLS_MITM"));

        // JSONL is valid and round-trips.
        let jl = std::fs::read_to_string(ds.jsonl_path()).unwrap();
        let first = jl.lines().next().unwrap();
        let back: Sample = serde_json::from_str(first).unwrap();
        assert_eq!(back, s);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
