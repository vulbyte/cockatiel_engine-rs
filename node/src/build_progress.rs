//! Pure build-progress estimation from build output.
//!
//! The node cannot know exactly how long a build will take, so progress is an
//! estimate: when `cargo metadata` gives a package count, each `Compiling`
//! line advances through 5..=95%; otherwise cargo builds use stage milestones
//! (5 -> 50 -> 90) and non-cargo builds simply go 0 -> 100. The estimator is
//! monotonic and never reports 100 before the build process exits successfully.

const CARGO_START: u32 = 5;
const CARGO_COMPILE_MAX: u32 = 95;
const FALLBACK_COMPILE: u32 = 50;
const FALLBACK_FINISHED: u32 = 90;

#[derive(Debug, Clone)]
pub struct BuildProgress {
    is_cargo: bool,
    total_crates: Option<u32>,
    compiled: u32,
    percent: u32,
    started: bool,
    pending: Vec<u8>,
}

impl BuildProgress {
    pub fn new(is_cargo: bool, total_crates: Option<u32>) -> BuildProgress {
        BuildProgress {
            is_cargo,
            total_crates: total_crates.filter(|n| *n > 0),
            compiled: 0,
            percent: 0,
            started: false,
            pending: Vec::new(),
        }
    }

    pub fn percent(&self) -> u32 {
        self.percent
    }

    /// Emit the initial cargo milestone (5%) once the build starts. Non-cargo
    /// builds stay at 0 until completion (0 -> 100).
    pub fn mark_started(&mut self) -> Option<u32> {
        if self.started {
            return None;
        }
        self.started = true;
        if self.is_cargo {
            self.advance(CARGO_START)
        } else {
            None
        }
    }

    /// Feed raw stdout/stderr bytes, returning the new percent when it rose.
    /// Partial lines are buffered until newline; overly long lines are capped
    /// so a build that writes binary/no-newline output cannot grow memory.
    pub fn feed_bytes(&mut self, bytes: &[u8]) -> Option<u32> {
        if bytes.is_empty() {
            return None;
        }
        self.pending.extend_from_slice(bytes);
        let mut best: Option<u32> = None;
        while let Some(pos) = self.pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=pos).collect();
            let text = String::from_utf8_lossy(&line);
            if let Some(p) = self.feed_line(&text) {
                best = Some(best.map_or(p, |b| b.max(p)));
            }
        }
        if self.pending.len() > 8192 {
            let keep = self.pending.len() - 4096;
            self.pending.drain(..keep);
        }
        best
    }

    /// Pure line parser: strips ANSI/control sequences and recognizes cargo
    /// progress lines. Returns the new percent when it increased.
    pub fn feed_line(&mut self, raw: &str) -> Option<u32> {
        let line = sanitize_line(raw);
        let trimmed = line.trim();
        if trimmed.is_empty() || !self.is_cargo {
            return None;
        }

        if let Some(candidate) = self.cargo_line_percent(trimmed) {
            return self.advance(candidate);
        }
        None
    }

    fn cargo_line_percent(&mut self, line: &str) -> Option<u32> {
        if line.contains("Finished ") {
            return Some(if self.total_crates.is_some() {
                CARGO_COMPILE_MAX
            } else {
                FALLBACK_FINISHED
            });
        }

        // Cargo's newer progress line: `Building [====> ] 3/10: a, b`.
        if let Some(ratio) = building_ratio(line) {
            let (done, total) = ratio;
            self.total_crates.get_or_insert(total);
            self.compiled = self.compiled.max(done);
            return Some(ratio_percent(done, total));
        }

        if line.contains("Compiling ") || line.contains("Building ") {
            self.compiled = self.compiled.saturating_add(1);
            return Some(match self.total_crates {
                Some(total) => ratio_percent(self.compiled.min(total), total),
                None => FALLBACK_COMPILE,
            });
        }
        None
    }

    fn advance(&mut self, candidate: u32) -> Option<u32> {
        let candidate = candidate.min(100);
        if candidate > self.percent {
            self.percent = candidate;
            Some(candidate)
        } else {
            None
        }
    }

    /// Successful build exit: always lands at 100%.
    pub fn finish_success(&mut self) -> u32 {
        self.percent = 100;
        100
    }
}

fn ratio_percent(done: u32, total: u32) -> u32 {
    if total == 0 {
        return FALLBACK_COMPILE;
    }
    let done = done.min(total) as u64;
    let total = total as u64;
    (5 + (done * 90) / total).min(CARGO_COMPILE_MAX as u64) as u32
}

fn building_ratio(line: &str) -> Option<(u32, u32)> {
    let rest = line.split_once("Building ")?.1;
    // Look for a compact `a/b` token before the optional `: crate list`.
    for token in rest.split(|c: char| c.is_whitespace() || c == ':' || c == ']') {
        let Some((a, b)) = token.split_once('/') else {
            continue;
        };
        if let (Ok(done), Ok(total)) = (a.parse::<u32>(), b.parse::<u32>())
            && total > 0
        {
            return Some((done, total));
        }
    }
    None
}

/// Strip ANSI escape sequences, carriage-return progress overwrites and
/// non-printable control characters from one output line.
fn sanitize_line(raw: &str) -> String {
    let raw = raw.trim_end_matches(['\r', '\n']);
    let raw = raw.rsplit('\r').next().unwrap_or(raw);
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            match chars.peek().copied() {
                // CSI: ESC [ parameters final-byte
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC: ESC ] ... BEL or ST
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\u{07}' {
                            break;
                        }
                        if c == '\u{1b}' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch.is_control() && ch != '\t' {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Best-effort package count from `cargo metadata --format-version 1` output.
pub fn package_count_from_metadata(bytes: &[u8]) -> Option<u32> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let packages = value.get("packages")?.as_array()?;
    if packages.is_empty() {
        return None;
    }
    u32::try_from(packages.len()).ok().filter(|n| *n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_package_count_parses_and_rejects_bad_input() {
        let ok = br#"{"packages":[{"name":"a"},{"name":"b"},{"name":"c"}]}"#;
        assert_eq!(package_count_from_metadata(ok), Some(3));
        assert_eq!(package_count_from_metadata(br#"{"packages":[]}"#), None);
        assert_eq!(package_count_from_metadata(br#"{"packages":{}}"#), None);
        assert_eq!(package_count_from_metadata(br#"{}"#), None);
        assert_eq!(package_count_from_metadata(b"not json"), None);
    }

    #[test]
    fn cargo_with_metadata_advances_monotonically_and_caps_at_95() {
        let mut p = BuildProgress::new(true, Some(10));
        assert_eq!(p.mark_started(), Some(5));
        assert_eq!(p.mark_started(), None);
        let mut prev = p.percent();
        for i in 1..=10u32 {
            let raw = format!("   Compiling crate{i} v0.1.0 (/tmp/crate{i})\n");
            let got = p.feed_bytes(raw.as_bytes()).unwrap();
            assert!(got > prev, "percent must increase at compile line {i}");
            assert!(got <= 95);
            prev = got;
        }
        // Extra compile lines cannot exceed the compiling cap.
        assert!(p.feed_line("Compiling extra v0").is_none());
        assert_eq!(p.percent(), 95);
        assert_eq!(p.feed_line("    Finished `release` profile [optimized] target(s)"), None);
        assert_eq!(p.finish_success(), 100);
        assert_eq!(p.percent(), 100);
    }

    #[test]
    fn cargo_without_metadata_uses_stage_milestones() {
        let mut p = BuildProgress::new(true, None);
        assert_eq!(p.mark_started(), Some(5));
        assert_eq!(p.feed_line("   Compiling alpha v0.1.0"), Some(50));
        // Repeated compile lines stay at the milestone (monotonic, no regress).
        assert_eq!(p.feed_line("   Compiling beta v0.1.0"), None);
        assert_eq!(
            p.feed_line("    Finished `release` profile [optimized] target(s)"),
            Some(90)
        );
        assert_eq!(p.finish_success(), 100);
    }

    #[test]
    fn building_ratio_progress_line_uses_its_fraction() {
        let mut p = BuildProgress::new(true, None);
        assert_eq!(p.feed_line("Building [=====>   ] 5/10: a, b"), Some(50));
        assert_eq!(p.feed_line("Building [=========> ] 9/10: a, b"), Some(86));
        // A malformed ratio does not panic or regress.
        assert_eq!(p.feed_line("Building [x] 999/0: weird"), Some(95));
        assert_eq!(p.feed_line("Building nonsense"), None);
    }

    #[test]
    fn non_cargo_reports_zero_then_hundred_only() {
        let mut p = BuildProgress::new(false, None);
        assert_eq!(p.mark_started(), None);
        assert_eq!(p.feed_bytes(b"echo Compiling fake\n"), None);
        assert_eq!(p.percent(), 0);
        assert_eq!(p.finish_success(), 100);
    }

    #[test]
    fn escaping_edge_cases_partial_lines_ansi_cr_and_invalid_utf8() {
        let mut p = BuildProgress::new(true, Some(4));
        assert_eq!(p.mark_started(), Some(5));
        // ANSI-colored Compiling, split across chunks.
        let line = b"\x1b[32m   Compiling\x1b[0m weird-name v0.1.0\r\n";
        let mid = line.len() / 2;
        let first = p.feed_bytes(&line[..mid]);
        assert_eq!(first, None, "incomplete line is buffered");
        let second = p.feed_bytes(&line[mid..]).unwrap();
        assert!(second > 5 && second <= 95);

        // Carriage-return progress overwrite: only the tail after \r counts.
        let pct = p
            .feed_line("\x1b[1mCompiling old\x1b[0m\r\x1b[32mCompiling next v1\x1b[0m")
            .unwrap();
        assert!(pct > second);

        // Invalid UTF-8 and control chars are lossy-sanitized without panic.
        let mut q = BuildProgress::new(true, Some(2));
        q.mark_started();
        let got = q.feed_bytes(b"\xff\xfe Compiling bad\x07 v1\n");
        assert!(got.is_some());
        assert!(q.percent() <= 95);

        // A giant line with no newline stays bounded.
        let mut r = BuildProgress::new(true, Some(10));
        r.feed_bytes(&vec![b'x'; 20_000]);
        assert!(r.pending.len() <= 8192);
    }

    #[test]
    fn zeros_and_out_of_range_ratio_are_safe() {
        let mut p = BuildProgress::new(true, Some(0));
        assert_eq!(p.mark_started(), Some(5));
        assert_eq!(p.feed_line("Compiling a v0"), Some(50));
        // More crates than total clamps at 95, never 100 before success.
        let mut q = BuildProgress::new(true, Some(1));
        q.mark_started();
        assert_eq!(q.feed_line("Compiling a v0"), Some(95));
        assert_eq!(q.feed_line("Compiling b v0"), None);
    }
}
