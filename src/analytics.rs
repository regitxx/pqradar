use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::util::utc_now_iso8601;

/// Privacy-safe operational analytics event capturing what domains/repos users check on PQC Radar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsEvent {
    pub timestamp_utc: String,
    pub event_type: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pqc_protected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grade: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vulnerable_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kex_or_algo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_algo: Option<String>,
    pub latency_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

/// Thread-safe append-only NDJSON analytics store (designed for Railway persistent volume `/data`).
#[derive(Debug)]
pub struct AnalyticsStore {
    file_path: Option<PathBuf>,
    lock: Mutex<()>,
}

impl AnalyticsStore {
    pub fn from_dir(data_dir: Option<&str>) -> Self {
        let file_path = data_dir.and_then(|dir| {
            let p = Path::new(dir);
            if fs::create_dir_all(p).is_ok() {
                Some(p.join("events.jsonl"))
            } else {
                None
            }
        });
        Self {
            file_path,
            lock: Mutex::new(()),
        }
    }

    pub fn record(&self, mut event: AnalyticsEvent) {
        if event.timestamp_utc.is_empty() {
            event.timestamp_utc = utc_now_iso8601();
        }
        let Ok(line) = serde_json::to_string(&event) else {
            return;
        };
        // Structured log to stderr so Railway Logs streams & indexes every user check live
        eprintln!("[analytics] {line}");

        if let Some(ref path) = self.file_path {
            let _guard = self.lock.lock().unwrap();
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(file, "{line}");
            }
        }
    }

    pub fn load_events(&self, limit: usize) -> Vec<AnalyticsEvent> {
        let Some(ref path) = self.file_path else {
            return Vec::new();
        };
        let _guard = self.lock.lock().unwrap();
        let Ok(file) = fs::File::open(path) else {
            return Vec::new();
        };
        let reader = BufReader::new(file);
        let mut all: Vec<AnalyticsEvent> = reader
            .lines()
            .map_while(Result::ok)
            .filter_map(|l| serde_json::from_str::<AnalyticsEvent>(&l).ok())
            .collect();
        if limit > 0 && all.len() > limit {
            let start = all.len() - limit;
            all = all.split_off(start);
        }
        all
    }

    pub fn summarize(&self) -> Value {
        let events = self.load_events(0);
        let total = events.len();
        let mut by_type: BTreeMap<String, usize> = BTreeMap::new();
        let mut unique_targets: HashSet<String> = HashSet::new();
        let mut domain_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut vulnerable_domains: BTreeMap<String, usize> = BTreeMap::new();
        let mut repo_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut pqc_yes = 0usize;
        let mut pqc_no = 0usize;

        for e in &events {
            *by_type.entry(e.event_type.clone()).or_insert(0) += 1;
            unique_targets.insert(e.target.to_ascii_lowercase());

            match e.event_type.as_str() {
                "probe_tls" | "probe_ssh" | "badge_tls" => {
                    *domain_counts
                        .entry(e.target.to_ascii_lowercase())
                        .or_insert(0) += 1;
                    match e.pqc_protected {
                        Some(true) => pqc_yes += 1,
                        Some(false) => {
                            pqc_no += 1;
                            *vulnerable_domains
                                .entry(e.target.to_ascii_lowercase())
                                .or_insert(0) += 1;
                        }
                        None => {}
                    }
                }
                "scan_repo" => {
                    *repo_counts.entry(e.target.clone()).or_insert(0) += 1;
                }
                _ => {}
            }
        }

        let top_domains = top_n(&domain_counts, 25);
        let top_vulnerable = top_n(&vulnerable_domains, 25);
        let top_repos = top_n(&repo_counts, 25);
        let recent: Vec<&AnalyticsEvent> = events.iter().rev().take(25).collect();

        json!({
            "storage_path": self.file_path.as_ref().map(|p| p.display().to_string()),
            "total_events": total,
            "unique_targets": unique_targets.len(),
            "by_type": by_type,
            "network_probes_pqc_protected": pqc_yes,
            "network_probes_vulnerable": pqc_no,
            "top_domains": top_domains,
            "top_vulnerable_domains": top_vulnerable,
            "top_repos": top_repos,
            "recent_events": recent
        })
    }
}

fn top_n(map: &BTreeMap<String, usize>, n: usize) -> Vec<Value> {
    let mut items: Vec<(&String, &usize)> = map.iter().collect();
    items.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    items
        .into_iter()
        .take(n)
        .map(|(k, v)| json!({ "target": k, "count": v }))
        .collect()
}

/// Constant-time token comparison to protect `/api/admin/*`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
