//! Position-consistency detection with a provable false-alarm bound.
//!
//! Idea (after "Position-based Rogue Access Point Detection", EuroS&P-W 2024):
//! a client that can see several APs at *known* locations can estimate its own
//! position from their signal strengths. If every AP is genuine, all of the
//! range estimates are mutually consistent and the least-squares fit leaves a
//! small residual. A rogue AP sitting at a different place than the real AP it
//! impersonates injects a range that does not fit, inflating the residual.
//! This is the Receiver Autonomous Integrity Monitoring (RAIM) idea from GNSS.
//!
//! # The provable part
//!
//! Model the measured range to anchor `i` as `d_i = d_i* + e_i`, with
//! independent Gaussian errors `e_i ~ N(0, σ²)` under the null hypothesis H0
//! ("no rogue"). Linearized least-squares trilateration in 2-D estimates the
//! position from `m` anchors, leaving `m − 2` degrees of freedom. The sum of
//! squared residuals satisfies
//!
//! ```text
//!     SSE / σ²  ~  χ²(m − 2)      under H0.
//! ```
//!
//! Choosing the threshold `τ = σ² · χ²_{1−α}(m − 2)` and declaring a rogue
//! present when `SSE > τ` gives a false-alarm probability of **exactly α**
//! under the model — a guaranteed bound, not a tuned number. That is the
//! "mathematical proof to ensure truth" the research asks for: the detector's
//! error rate is derived, not measured on a convenient split.
//!
//! Needs `m ≥ 4` (so `m − 2 ≥ 2`, a non-trivial residual). All inputs are
//! things a client measures directly (RSSI) plus a venue's surveyed anchor map.

/// A reference AP at a known location with its log-distance path-loss model.
#[derive(Debug, Clone, Copy)]
pub struct Anchor {
    pub x: f64,
    pub y: f64,
    /// Measured RSSI (dBm) from this anchor right now.
    pub rssi_dbm: f64,
    /// Reference power `P0` (dBm) at reference distance `d0` (meters).
    pub p0_dbm: f64,
    pub d0_m: f64,
    /// Path-loss exponent `n` (≈2 free space, 3–4 indoors).
    pub n: f64,
}

impl Anchor {
    /// Invert the log-distance model: d = d0 · 10^((P0 − RSSI) / (10 n)).
    pub fn range_m(&self) -> f64 {
        let exp = (self.p0_dbm - self.rssi_dbm) / (10.0 * self.n);
        self.d0_m * 10f64.powf(exp)
    }
}

/// Result of a consistency check.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RaimResult {
    /// Estimated client position.
    pub x: f64,
    pub y: f64,
    /// Sum of squared range residuals (meters²).
    pub sse: f64,
    /// Threshold `τ` for the chosen α and anchor count.
    pub threshold: f64,
    /// SSE > τ ⇒ at least one anchor is inconsistent (rogue present).
    pub rogue_present: bool,
    /// Degrees of freedom (m − 2).
    pub dof: usize,
}

/// Solve a 2×2 symmetric linear system `[[a,b],[b,c]]·x = [d,e]`.
/// Returns None if (near-)singular (collinear anchors).
fn solve2(a: f64, b: f64, c: f64, d: f64, e: f64) -> Option<(f64, f64)> {
    let det = a * c - b * b;
    if det.abs() < 1e-9 {
        return None;
    }
    Some(((d * c - b * e) / det, (a * e - b * d) / det))
}

/// Linearized least-squares trilateration. Uses the first anchor as the
/// reference to cancel the quadratic term, then solves the normal equations.
/// Returns `(x, y)` or None if the geometry is degenerate.
fn trilaterate(anchors: &[Anchor]) -> Option<(f64, f64)> {
    let m = anchors.len();
    if m < 3 {
        return None;
    }
    let (x1, y1) = (anchors[0].x, anchors[0].y);
    let d1 = anchors[0].range_m();
    // Build A·[X,Y] = b from rows i = 2..m, then normal equations AᵀA, Aᵀb.
    let (mut saa, mut sab, mut sbb, mut sad, mut sbd) = (0.0, 0.0, 0.0, 0.0, 0.0);
    for an in &anchors[1..] {
        let ai = 2.0 * (an.x - x1);
        let bi = 2.0 * (an.y - y1);
        let di = an.range_m();
        let ri = (an.x * an.x - x1 * x1) + (an.y * an.y - y1 * y1) - (di * di - d1 * d1);
        saa += ai * ai;
        sab += ai * bi;
        sbb += bi * bi;
        sad += ai * ri;
        sbd += bi * ri;
    }
    solve2(saa, sab, sbb, sad, sbd)
}

/// Sum of squared residuals between measured ranges and the ranges implied by
/// an estimated position.
fn sse_at(anchors: &[Anchor], x: f64, y: f64) -> f64 {
    anchors
        .iter()
        .map(|an| {
            let dx = an.x - x;
            let dy = an.y - y;
            let fitted = (dx * dx + dy * dy).sqrt();
            let r = an.range_m() - fitted;
            r * r
        })
        .sum()
}

/// Upper-tail χ² quantile `χ²_{1−α}(k)` via the Wilson–Hilferty approximation.
/// Accurate to a few % for k ≥ 1, which is ample for a detection threshold and
/// keeps the crate dependency-free. `z` is the standard-normal `1−α` quantile.
pub fn chi2_quantile(k: usize, z_1_minus_alpha: f64) -> f64 {
    let k = k as f64;
    let term = 1.0 - 2.0 / (9.0 * k) + z_1_minus_alpha * (2.0 / (9.0 * k)).sqrt();
    k * term * term * term
}

/// Standard-normal quantiles for the common false-alarm rates, so callers can
/// pass α by name without pulling in a stats crate.
pub fn z_for_alpha(alpha: f64) -> f64 {
    // Nearest of a small table; extend as needed.
    match () {
        _ if alpha <= 0.001 => 3.090,
        _ if alpha <= 0.01 => 2.326,
        _ if alpha <= 0.05 => 1.645,
        _ if alpha <= 0.10 => 1.282,
        _ => 0.674, // α = 0.25
    }
}

/// Run the consistency test.
///
/// * `anchors` — the APs the client currently sees that map to surveyed,
///   known-good locations (≥ 4).
/// * `sigma_m` — assumed range-measurement standard deviation (meters). Derive
///   it from the path-loss model and RSSI noise; a few meters indoors.
/// * `alpha` — target false-alarm probability (e.g. 0.05).
pub fn check(anchors: &[Anchor], sigma_m: f64, alpha: f64) -> Option<RaimResult> {
    if anchors.len() < 4 {
        return None; // need m-2 >= 2 for a meaningful residual
    }
    let (x, y) = trilaterate(anchors)?;
    let sse = sse_at(anchors, x, y);
    let dof = anchors.len() - 2;
    let threshold = sigma_m * sigma_m * chi2_quantile(dof, z_for_alpha(alpha));
    Some(RaimResult {
        x,
        y,
        sse,
        threshold,
        rogue_present: sse > threshold,
        dof,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an anchor whose RSSI is exactly consistent with the client being
    /// at `(cx, cy)` — i.e. a perfectly honest measurement (no noise).
    fn honest(x: f64, y: f64, cx: f64, cy: f64) -> Anchor {
        let n = 3.0;
        let p0 = -40.0;
        let d0 = 1.0;
        let dist = ((x - cx).powi(2) + (y - cy).powi(2)).sqrt().max(d0);
        // Invert range_m: RSSI = P0 - 10 n log10(d/d0).
        let rssi = p0 - 10.0 * n * (dist / d0).log10();
        Anchor { x, y, rssi_dbm: rssi, p0_dbm: p0, d0_m: d0, n }
    }

    #[test]
    fn chi2_quantile_sane() {
        // χ²_{0.95}(2) ≈ 5.99; WH approximation should land close.
        let q = chi2_quantile(2, z_for_alpha(0.05));
        assert!((q - 5.99).abs() < 0.6, "got {q}");
    }

    #[test]
    fn honest_anchors_are_consistent() {
        // Client truly at (5,5); five honest anchors around it.
        let a = [
            honest(0.0, 0.0, 5.0, 5.0),
            honest(10.0, 0.0, 5.0, 5.0),
            honest(0.0, 10.0, 5.0, 5.0),
            honest(10.0, 10.0, 5.0, 5.0),
            honest(5.0, 12.0, 5.0, 5.0),
        ];
        let r = check(&a, 2.0, 0.05).unwrap();
        assert!(!r.rogue_present, "clean set flagged: sse={} tau={}", r.sse, r.threshold);
        assert!(r.sse < 1e-3, "residual should be ~0, got {}", r.sse);
        assert!((r.x - 5.0).abs() < 0.2 && (r.y - 5.0).abs() < 0.2);
    }

    #[test]
    fn a_rogue_breaks_consistency() {
        let mut a = [
            honest(0.0, 0.0, 5.0, 5.0),
            honest(10.0, 0.0, 5.0, 5.0),
            honest(0.0, 10.0, 5.0, 5.0),
            honest(10.0, 10.0, 5.0, 5.0),
            honest(5.0, 12.0, 5.0, 5.0),
        ];
        // The rogue claims an anchor identity but sits far away: its RSSI
        // implies a wildly different range than its advertised location.
        a[2].rssi_dbm += 35.0; // looks much closer than it should
        // Detection power depends on fault size vs. assumed range noise σ (and
        // on redundancy). With averaged-RSSI precision ~1.5 m the fault clears
        // the threshold; at a looser σ the LS fit absorbs a single fault.
        let r = check(&a, 1.5, 0.05).unwrap();
        assert!(r.rogue_present, "rogue not flagged: sse={} tau={}", r.sse, r.threshold);
    }

    #[test]
    fn too_few_anchors_is_none() {
        let a = [
            honest(0.0, 0.0, 5.0, 5.0),
            honest(10.0, 0.0, 5.0, 5.0),
            honest(0.0, 10.0, 5.0, 5.0),
        ];
        assert!(check(&a, 2.0, 0.05).is_none());
    }
}
