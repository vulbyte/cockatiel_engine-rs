//! Engine-owned metrics database (`stats.db`).
//!
//! Modules (and the engine itself) report named numeric samples — cpu, ram,
//! gpu, disk, … — which are appended here with a timestamp. A periodic task
//! prunes samples older than the retention window, and `stats_chart` reads a
//! bucketed time series for the TUI/web graphs.
//!
//! This is deliberately a SEPARATE database from the timeline DB so metric
//! history never bloats the message store (and can be aged out on its own).

use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::sync::Mutex;
use turso::Value;

pub type SharedStatsDb = Arc<StatsDb>;

pub struct StatsDb {
    conn: Mutex<turso::Connection>,
    retention_ms: i64,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn f64_of(v: &Value) -> f64 {
    match v {
        Value::Integer(i) => *i as f64,
        Value::Real(r) => *r,
        _ => 0.0,
    }
}

impl StatsDb {
    /// Open (creating if needed) the stats DB at `path`. `retention_hours`
    /// bounds how long samples are kept.
    pub async fn open(path: &Path, retention_hours: u32) -> Result<Self, String> {
        let db = turso::Builder::new_local(path.to_string_lossy().as_ref())
            .build()
            .await
            .map_err(|e| e.to_string())?;
        let conn = db.connect().map_err(|e| e.to_string())?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS metric_samples (\
                ts_ms INTEGER NOT NULL, source TEXT NOT NULL, metric TEXT NOT NULL, value REAL NOT NULL)",
            (),
        )
        .await
        .map_err(|e| e.to_string())?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_metric_ts ON metric_samples (metric, ts_ms)",
            (),
        )
        .await
        .map_err(|e| e.to_string())?;
        let retention_ms = (retention_hours.max(1) as i64) * 3_600_000;
        Ok(Self {
            conn: Mutex::new(conn),
            retention_ms,
        })
    }

    /// Append one sample. `source` identifies the reporter (module name or
    /// "engine"); `metric` is the metric name (e.g. "ram", "cpu").
    pub async fn ingest(&self, source: &str, metric: &str, value: f32) -> Result<(), String> {
        let conn = self.conn.lock().await;
        conn.execute(
            "INSERT INTO metric_samples (ts_ms, source, metric, value) VALUES (?, ?, ?, ?)",
            turso::params![now_ms(), source, metric, value as f64],
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Delete samples older than the retention window.
    pub async fn prune(&self) -> Result<usize, String> {
        let cutoff = now_ms() - self.retention_ms;
        let conn = self.conn.lock().await;
        conn.execute(
            "DELETE FROM metric_samples WHERE ts_ms < ?",
            turso::params![cutoff],
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(0)
    }

    /// Distinct metric names with their source/sample counts and latest value.
    /// Aggregated in Rust with simple row reads (turso 0.1.5 panics on GROUP BY /
    /// subqueries, so the SQL stays to plain scans).
    pub async fn metrics(&self) -> Result<serde_json::Value, String> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare("SELECT metric, source, ts_ms, value FROM metric_samples")
            .await
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(()).await.map_err(|e| e.to_string())?;
        struct Agg {
            count: i64,
            sources: std::collections::HashSet<String>,
            latest: f64,
            latest_ms: i64,
        }
        let mut map: std::collections::BTreeMap<String, Agg> = std::collections::BTreeMap::new();
        while let Some(row) = rows.next().await.map_err(|e| e.to_string())? {
            let metric = match row.get_value(0) {
                Ok(Value::Text(s)) => s,
                _ => continue,
            };
            let source = match row.get_value(1) {
                Ok(Value::Text(s)) => s,
                _ => String::new(),
            };
            let ts = f64_of(&row.get_value(2).unwrap_or(Value::Integer(0))) as i64;
            let val = f64_of(&row.get_value(3).unwrap_or(Value::Real(0.0)));
            let e = map.entry(metric).or_insert_with(|| Agg {
                count: 0,
                sources: std::collections::HashSet::new(),
                latest: 0.0,
                latest_ms: i64::MIN,
            });
            e.count += 1;
            if !source.is_empty() {
                e.sources.insert(source);
            }
            if ts >= e.latest_ms {
                e.latest = val;
                e.latest_ms = ts;
            }
        }
        let out: Vec<serde_json::Value> = map
            .into_iter()
            .map(|(metric, a)| {
                json!({
                    "metric": metric,
                    "sources": a.sources.len(),
                    "samples": a.count,
                    "latest": a.latest,
                    "latest_ms": a.latest_ms.max(0),
                })
            })
            .collect();
        Ok(serde_json::Value::Array(out))
    }

    /// Summary stats for the database-manager view (simple scan, no aggregates).
    pub async fn info(&self) -> Result<serde_json::Value, String> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare("SELECT ts_ms, metric FROM metric_samples")
            .await
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(()).await.map_err(|e| e.to_string())?;
        let mut samples = 0i64;
        let mut oldest = i64::MAX;
        let mut newest = i64::MIN;
        let mut metrics: std::collections::HashSet<String> = std::collections::HashSet::new();
        while let Some(row) = rows.next().await.map_err(|e| e.to_string())? {
            let ts = f64_of(&row.get_value(0).unwrap_or(Value::Integer(0))) as i64;
            if let Ok(Value::Text(m)) = row.get_value(1) {
                metrics.insert(m);
            }
            samples += 1;
            oldest = oldest.min(ts);
            newest = newest.max(ts);
        }
        if samples == 0 {
            oldest = 0;
            newest = 0;
        }
        Ok(json!({
            "samples": samples,
            "oldest_ms": oldest,
            "newest_ms": newest,
            "metrics": metrics.len(),
            "retention_ms": self.retention_ms,
        }))
    }

    /// Count samples older than `cutoff_ms` (cleanup preview).
    pub async fn count_older(&self, cutoff_ms: i64) -> Result<i64, String> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare("SELECT COUNT(*) FROM metric_samples WHERE ts_ms < ?")
            .await
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(turso::params![cutoff_ms]).await.map_err(|e| e.to_string())?;
        Ok(if let Some(row) = rows.next().await.map_err(|e| e.to_string())? {
            f64_of(&row.get_value(0).unwrap_or(Value::Integer(0))) as i64
        } else {
            0
        })
    }

    /// Delete samples older than `cutoff_ms`.
    pub async fn delete_older(&self, cutoff_ms: i64) -> Result<(), String> {
        let conn = self.conn.lock().await;
        conn.execute(
            "DELETE FROM metric_samples WHERE ts_ms < ?",
            turso::params![cutoff_ms],
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// A bucketed time series for `metric` over the last `window_secs`,
    /// optionally filtered to one `source`. Bucketing is done in Rust (simple
    /// row read; no GROUP BY) so it works on turso 0.1.5.
    pub async fn chart(
        &self,
        metric: &str,
        source: Option<&str>,
        window_secs: u32,
        buckets: u32,
    ) -> Result<serde_json::Value, String> {
        let window_ms = (window_secs.max(1) as i64) * 1000;
        let buckets = buckets.max(1) as i64;
        let bucket_ms = (window_ms / buckets).max(1);
        let start = now_ms() - window_ms;
        let source = source.filter(|s| !s.is_empty());

        let conn = self.conn.lock().await;
        let mut agg: std::collections::BTreeMap<i64, (f64, f64, f64, i64)> =
            std::collections::BTreeMap::new();
        if let Some(src) = source {
            let mut stmt = conn
                .prepare(
                    "SELECT ts_ms, value FROM metric_samples                      WHERE metric = ? AND source = ? AND ts_ms >= ? ORDER BY ts_ms",
                )
                .await
                .map_err(|e| e.to_string())?;
            let mut rows = stmt
                .query(turso::params![metric, src, start])
                .await
                .map_err(|e| e.to_string())?;
            while let Some(row) = rows.next().await.map_err(|e| e.to_string())? {
                let ts = f64_of(&row.get_value(0).unwrap_or(Value::Integer(0))) as i64;
                let val = f64_of(&row.get_value(1).unwrap_or(Value::Real(0.0)));
                let b = (ts - start) / bucket_ms;
                let e = agg.entry(b).or_insert((0.0, f64::MIN, f64::MAX, 0));
                e.0 += val;
                e.1 = e.1.max(val);
                e.2 = e.2.min(val);
                e.3 += 1;
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT ts_ms, value FROM metric_samples                      WHERE metric = ? AND ts_ms >= ? ORDER BY ts_ms",
                )
                .await
                .map_err(|e| e.to_string())?;
            let mut rows = stmt
                .query(turso::params![metric, start])
                .await
                .map_err(|e| e.to_string())?;
            while let Some(row) = rows.next().await.map_err(|e| e.to_string())? {
                let ts = f64_of(&row.get_value(0).unwrap_or(Value::Integer(0))) as i64;
                let val = f64_of(&row.get_value(1).unwrap_or(Value::Real(0.0)));
                let b = (ts - start) / bucket_ms;
                let e = agg.entry(b).or_insert((0.0, f64::MIN, f64::MAX, 0));
                e.0 += val;
                e.1 = e.1.max(val);
                e.2 = e.2.min(val);
                e.3 += 1;
            }
        }

        let series: Vec<serde_json::Value> = agg
            .into_iter()
            .map(|(b, (sum, max, min, n))| {
                json!({
                    "bucket": b,
                    "t_ms": start + b * bucket_ms,
                    "avg": if n > 0 { sum / n as f64 } else { 0.0 },
                    "max": max,
                    "min": min,
                    "n": n,
                })
            })
            .collect();

        Ok(json!({
            "metric": metric,
            "source": source.unwrap_or(""),
            "window_secs": window_secs,
            "buckets": buckets,
            "bucket_ms": bucket_ms,
            "start_ms": start,
            "series": series,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ingest_chart_and_metrics_round_trip() {
        let dir = std::env::temp_dir().join(format!("ckt-stats-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stats.db");
        let db = StatsDb::open(&path, 1).await.unwrap();

        db.ingest("engine", "ram", 100.0).await.unwrap();
        db.ingest("engine", "ram", 300.0).await.unwrap();
        db.ingest("twitch-adapter", "cpu", 55.0).await.unwrap();

        let metrics = db.metrics().await.unwrap();
        assert_eq!(metrics.as_array().unwrap().len(), 2, "ram + cpu");
        // Exercises the aggregate/scan paths (no GROUP BY/DISTINCT SQL).
        let info = db.info().await.unwrap();
        assert_eq!(info["samples"], 3);
        assert_eq!(info["metrics"], 2);
        let preview = db.count_older(now_ms()).await.unwrap();
        assert_eq!(preview, 3);

        let chart = db.chart("ram", None, 3600, 60).await.unwrap();
        let series = chart.get("series").and_then(|v| v.as_array()).unwrap();
        let n: i64 = series
            .iter()
            .filter_map(|p| p.get("n").and_then(|v| v.as_i64()))
            .sum();
        assert_eq!(n, 2, "both ram samples land in the window");

        // Source filter narrows the series.
        let twitch = db.chart("ram", Some("engine"), 3600, 60).await.unwrap();
        assert!(twitch.get("series").unwrap().is_array());

        db.prune().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}
