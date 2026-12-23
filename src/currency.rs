//! Donation currency conversion / purchasing-power-parity scoring.
//!
//! The table is streamer-editable JSON (`currency_rates.json`). FX rates come
//! from Frankfurter (units per USD) and are refreshed in the background; PPP
//! rates are operator-maintained and survive every refresh. Both are expressed
//! as USD per one unit of the currency, so `amount * rate / 1000` yields the
//! same score scale as the original 1 USD = 1000 rule.

use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::{OnceLock, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// USD per one unit of a currency. `fx` is the market rate; `ppp` adjusts for
/// local purchasing power.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct CurrencyRate {
    pub fx_usd_per_unit: f32,
    pub ppp_usd_per_unit: f32,
}

/// The on-disk (and in-memory) rate table. `basis` is the configured scoring
/// basis ("ppp" or "fx"); the refresh task preserves the PPP column.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurrencyTable {
    pub updated_at: String,
    pub base: String,
    pub basis: String,
    pub rates: BTreeMap<String, CurrencyRate>,
}

impl Default for CurrencyTable {
    fn default() -> Self {
        let mut rates = BTreeMap::new();
        let mut add = |code: &str, fx: f32, ppp: f32| {
            rates.insert(
                code.to_string(),
                CurrencyRate {
                    fx_usd_per_unit: fx,
                    ppp_usd_per_unit: ppp,
                },
            );
        };
        add("USD", 1.0, 1.0);
        add("EUR", 1.08, 1.43);
        add("CNY", 0.138, 0.256);
        add("JPY", 0.0067, 0.010);
        add("GBP", 1.27, 1.43);
        add("INR", 0.012, 0.040);
        add("AUD", 0.66, 0.667);
        add("CAD", 0.73, 0.80);
        add("BRL", 0.18, 0.40);
        add("MXN", 0.050, 0.105);
        Self {
            updated_at: String::new(),
            base: "USD".to_string(),
            basis: "ppp".to_string(),
            rates,
        }
    }
}

impl CurrencyTable {
    /// Credible built-in defaults for every supported currency.
    pub fn defaults() -> Self {
        Self::default()
    }

    /// Load the table from `path`, falling back to defaults when the file is
    /// missing, unreadable, or not valid JSON. Never fatal.
    pub fn load(path: impl AsRef<Path>) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|content| serde_json::from_str(&content).ok())
            .unwrap_or_default()
    }

    /// Persist best-effort. A failed write must not take the engine down.
    pub fn save(&self, path: impl AsRef<Path>) {
        let Ok(pretty) = serde_json::to_string_pretty(self) else {
            return;
        };
        let path = path.as_ref().to_path_buf();
        if let Err(e) = crate::config::write_atomic(&path, &pretty) {
            eprintln!(
                "[Currency] failed to save rates to {}: {}",
                path.display(),
                e
            );
        }
    }

    /// The rate for `currency`, case-insensitively. Empty means USD; unknown
    /// currencies use the USD fallback (or a neutral 1.0 rate if a corrupt
    /// file omitted USD entirely).
    fn rate_for(&self, currency: &str) -> CurrencyRate {
        let code = currency.trim();
        if code.is_empty() {
            return self.usd_fallback();
        }
        let upper = code.to_ascii_uppercase();
        self.rates
            .get(&upper)
            .or_else(|| {
                self.rates
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(code))
                    .map(|(_, rate)| rate)
            })
            .copied()
            .unwrap_or_else(|| self.usd_fallback())
    }

    fn usd_fallback(&self) -> CurrencyRate {
        self.rates.get("USD").copied().unwrap_or(CurrencyRate {
            fx_usd_per_unit: 1.0,
            ppp_usd_per_unit: 1.0,
        })
    }

    /// Normalize an amount into PPP-adjusted millionths of a USD-equivalent
    /// unit, always using the PPP rate regardless of the configured basis.
    fn ppp_micros(&self, amount_micros: i64, currency: &str) -> i64 {
        let rate = self.rate_for(currency).ppp_usd_per_unit as f64;
        if !rate.is_finite() || rate <= 0.0 {
            return 0;
        }
        let normalized = amount_micros as f64 * rate;
        if !normalized.is_finite() || normalized <= 0.0 {
            0
        } else if normalized >= i64::MAX as f64 {
            i64::MAX
        } else {
            normalized.round() as i64
        }
    }

    fn delta(&self, amount_micros: i64, currency: &str, basis: &str) -> i32 {
        let rate = self.rate_for(currency);
        let selected = if basis.eq_ignore_ascii_case("ppp") {
            rate.ppp_usd_per_unit
        } else {
            rate.fx_usd_per_unit
        };
        if !selected.is_finite() || selected <= 0.0 {
            return 0;
        }
        let score = (amount_micros as f32 * selected / 1000.0).round();
        if !score.is_finite() || score <= 0.0 {
            0
        } else if score >= i32::MAX as f32 {
            i32::MAX
        } else {
            score as i32
        }
    }
}

/// Convert a donation amount (millionths of `currency`) into score for the
/// given basis. Unknown currencies use USD; negative amounts clamp to zero.
/// The running engine uses [`current_score_delta`]; this direct form is the
/// testable / caller-supplied-table entry point.
#[cfg_attr(not(test), allow(dead_code))]
pub fn score_delta(amount_micros: i64, currency: &str, basis: &str) -> i32 {
    CurrencyTable::defaults().delta(amount_micros, currency, basis)
}

static TABLE: OnceLock<RwLock<CurrencyTable>> = OnceLock::new();

fn global_table() -> &'static RwLock<CurrencyTable> {
    TABLE.get_or_init(|| RwLock::new(CurrencyTable::defaults()))
}

fn store_table(table: CurrencyTable) {
    *global_table().write().unwrap() = table;
}

fn snapshot_table() -> CurrencyTable {
    global_table().read().unwrap().clone()
}

/// Initialise the global table from `path`, applying the configured basis.
/// Safe to call again (e.g. in tests): it replaces the current table.
pub fn init(path: impl AsRef<Path>, basis: &str) {
    let mut table = CurrencyTable::load(path);
    table.basis = basis.to_string();
    store_table(table);
}

/// Score a donation using the current global table (defaults if [`init`] has
/// not run yet). `basis` comes from the table loaded by [`init`].
pub fn current_score_delta(amount_micros: i64, currency: &str) -> i32 {
    let table = global_table().read().unwrap();
    table.delta(amount_micros, currency, &table.basis)
}

/// Normalize a donation into PPP-adjusted millionths of a USD-equivalent unit
/// using the current global table. Always uses the PPP column, independent of
/// the table's configured scoring basis; negative amounts clamp to zero and
/// overflow saturates at `i64::MAX`.
pub fn current_ppp_micros(amount_micros: i64, currency: &str) -> i64 {
    let table = global_table().read().unwrap();
    table.ppp_micros(amount_micros, currency)
}

/// Apply a Frankfurter-style `rates` map (units per USD) to the known
/// currencies, preserving each PPP value. Unknown currency codes are ignored.
fn apply_rates(table: &mut CurrencyTable, rates: &BTreeMap<String, f32>) {
    for (code, units_per_usd) in rates {
        if !units_per_usd.is_finite() || *units_per_usd <= 0.0 {
            continue;
        }
        if let Some(rate) = table.rates.get_mut(&code.to_ascii_uppercase()) {
            rate.fx_usd_per_unit = 1.0 / units_per_usd;
        }
    }
}

#[derive(Debug, serde::Deserialize)]
struct FrankfurterResponse {
    #[serde(default)]
    rates: BTreeMap<String, f32>,
}

fn parse_frankfurter_response(value: serde_json::Value) -> Option<BTreeMap<String, f32>> {
    serde_json::from_value::<FrankfurterResponse>(value)
        .ok()
        .map(|r| r.rates)
        .filter(|r| !r.is_empty())
}

fn now_millis_string() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().to_string())
        .unwrap_or_default()
}

/// One refresh cycle: GET `url`, update FX rates, persist, and swap the global
/// table. On any failure the current table is kept untouched.
async fn refresh_once(client: &reqwest::Client, path: &str, url: &str, basis: &str) {
    let response = match client.get(url).send().await {
        Ok(response) => match response.error_for_status() {
            Ok(response) => response,
            Err(e) => {
                eprintln!("[Currency] rate refresh failed ({}): {}", url, e);
                return;
            }
        },
        Err(e) => {
            eprintln!("[Currency] rate refresh failed ({}): {}", url, e);
            return;
        }
    };
    let payload: serde_json::Value = match response.json().await {
        Ok(payload) => payload,
        Err(e) => {
            eprintln!("[Currency] rate refresh parse failed ({}): {}", url, e);
            return;
        }
    };
    let Some(rates) = parse_frankfurter_response(payload) else {
        eprintln!("[Currency] rate refresh response had no rates: {}", url);
        return;
    };

    let mut table = snapshot_table();
    apply_rates(&mut table, &rates);
    table.basis = basis.to_string();
    table.updated_at = now_millis_string();
    table.save(path);
    store_table(table);
}

/// Refresh FX rates in the background immediately, then every
/// `refresh_secs`. A zero interval falls back to one hour to avoid a hot loop.
pub fn spawn_refresh_task(path: String, url: String, refresh_secs: u32, basis: String) {
    tokio::spawn(async move {
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
        {
            Ok(client) => client,
            Err(e) => {
                eprintln!("[Currency] could not build HTTP client: {}", e);
                return;
            }
        };
        let interval = Duration::from_secs(if refresh_secs == 0 {
            3600
        } else {
            refresh_secs as u64
        });
        loop {
            refresh_once(&client, &path, &url, &basis).await;
            tokio::time::sleep(interval).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usd_is_one_thousand_per_unit() {
        assert_eq!(score_delta(1_000_000, "USD", "fx"), 1_000);
        assert_eq!(score_delta(1_000_000, "usd", "ppp"), 1_000);
    }

    #[test]
    fn eur_uses_ppp_and_fx_rates() {
        // 1 EUR at PPP 1.43 = 1430; at FX 1.08 = 1080.
        assert_eq!(score_delta(1_000_000, "EUR", "ppp"), 1_430);
        assert_eq!(score_delta(1_000_000, "EUR", "fx"), 1_080);
        assert_eq!(score_delta(1_000_000, "eur", "PPP"), 1_430);
    }

    #[test]
    fn unknown_and_empty_currency_fall_back_to_usd() {
        assert_eq!(score_delta(1_000_000, "XYZ", "fx"), 1_000);
        assert_eq!(score_delta(1_000_000, "", "ppp"), 1_000);
    }

    #[test]
    fn negative_zero_and_overflow_clamp() {
        assert_eq!(score_delta(0, "USD", "ppp"), 0);
        assert_eq!(score_delta(-1_000_000, "USD", "ppp"), 0);
        assert_eq!(score_delta(i64::MAX, "USD", "ppp"), i32::MAX);
    }

    #[test]
    fn load_missing_or_corrupt_falls_back_to_defaults() {
        let dir = std::env::temp_dir().join(format!("ckt-currency-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing.json");
        let table = CurrencyTable::load(&missing);
        assert_eq!(table.rates.len(), 10);
        assert_eq!(table.rates["USD"].fx_usd_per_unit, 1.0);

        let corrupt = dir.join("corrupt.json");
        std::fs::write(&corrupt, "{not json").unwrap();
        let table = CurrencyTable::load(&corrupt);
        assert_eq!(table.rates.len(), 10);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refresh_parse_updates_fx_and_preserves_ppp() {
        let mut table = CurrencyTable::defaults();
        let old_ppp = table.rates["EUR"].ppp_usd_per_unit;
        let mut rates = BTreeMap::new();
        rates.insert("EUR".to_string(), 0.92);
        rates.insert("JPY".to_string(), 150.0);
        rates.insert("XYZ".to_string(), 2.0);
        apply_rates(&mut table, &rates);

        assert!((table.rates["EUR"].fx_usd_per_unit - 1.0 / 0.92).abs() < 1e-6);
        assert_eq!(table.rates["EUR"].ppp_usd_per_unit, old_ppp);
        assert!((table.rates["JPY"].fx_usd_per_unit - 1.0 / 150.0).abs() < 1e-6);
        assert!(!table.rates.contains_key("XYZ"));
    }

    #[test]
    fn frankfurter_response_ignores_non_rate_top_level_fields() {
        // Real responses also carry amount/base/date; those must not break
        // the rates map (the original nested-map parser did).
        let payload = serde_json::json!({
            "amount": 1.0,
            "base": "USD",
            "date": "2026-10-26",
            "rates": {"EUR": 0.89, "JPY": 157.4}
        });
        let rates = parse_frankfurter_response(payload).expect("rates");
        assert_eq!(rates["EUR"], 0.89);
        assert_eq!(rates["JPY"], 157.4);
        assert!(parse_frankfurter_response(serde_json::json!({"rates": {}})).is_none());
    }

    #[test]
    fn current_score_delta_handles_uninitialised_global() {
        // Before init the global table is the built-in default (PPP basis).
        assert_eq!(current_score_delta(1_000_000, "USD"), 1_000);
    }

    #[test]
    fn current_ppp_micros_normalizes_with_ppp_regardless_of_basis() {
        // 100 KES with a 0.01 USD PPP rate = 1.00 USD = 1_000_000 micros.
        // The table is configured for FX with a different FX rate; the
        // achievement normalization must ignore both.
        let mut table = CurrencyTable::defaults();
        table.rates.insert(
            "KES".to_string(),
            CurrencyRate {
                fx_usd_per_unit: 0.007,
                ppp_usd_per_unit: 0.01,
            },
        );
        table.basis = "fx".to_string();
        let dir = std::env::temp_dir().join(format!("ckt-currency-ppp-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rates.json");
        table.save(&path);
        init(&path, "fx");

        assert_eq!(current_ppp_micros(100_000_000, "KES"), 1_000_000);
        assert_eq!(current_ppp_micros(100_000_000, "kes"), 1_000_000);
        // Scoring keeps its basis-dependent behavior and is unaffected.
        assert_eq!(current_score_delta(100_000_000, "KES"), 700);
        // Flipping the table to PPP changes scoring but not the normalization.
        init(&path, "ppp");
        assert_eq!(current_score_delta(100_000_000, "KES"), 1_000);
        assert_eq!(current_ppp_micros(100_000_000, "KES"), 1_000_000);
        // Negative clamps to zero; overflow saturates.
        assert_eq!(current_ppp_micros(-100_000_000, "KES"), 0);
        assert_eq!(current_ppp_micros(i64::MAX, "USD"), i64::MAX);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
