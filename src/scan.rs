use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use regex::bytes::Regex;
use sha2::{Digest, Sha256};

use crate::rules::{self, Rule};

/// Test key shipped inside Netty's OpenSsl, not owned by the app.
const KNOWN_LIBRARY_KEYS: [&str; 1] = ["CCBtayYNDrM3NFnkBbwTd6gaWp"];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Location {
    pub path: String,
    pub line: Option<usize>,
}

pub struct Finding {
    pub rule: usize,
    /// The raw value. Never printed; only used for masking and fingerprints.
    value: String,
    pub locations: BTreeSet<Location>,
}

impl Finding {
    pub fn masked(&self, rule: &Rule) -> String {
        mask(rule, &self.value)
    }

    /// Stable id for ignore files. A hash, so it reveals nothing about the key.
    pub fn fingerprint(&self, rule: &Rule) -> String {
        let digest = Sha256::digest(format!("{}|{}", rule.id, self.value));
        digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Default)]
pub struct Stats {
    pub files: usize,
    pub skipped: usize,
    pub unreadable: usize,
    pub encrypted_ipa: bool,
}

pub struct Scanner {
    pub rules: Vec<Rule>,
    pub findings: BTreeMap<(usize, String), Finding>,
    pub stats: Stats,
    utf16: Regex,
}

static MASK_PREFIX: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^(sk-(?:proj|svcacct|admin|ant)-|sb_secret_|sb_publishable_|[a-z]+_live_|[a-z]+_test_|xnd_production_|Mid-server-|GOCSPX-|github_pat_|https://hooks\.slack\.com/services/)").unwrap()
});

impl Default for Scanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner {
    pub fn new() -> Self {
        Scanner {
            rules: rules::load(),
            findings: BTreeMap::new(),
            stats: Stats::default(),
            utf16: Regex::new(r"(?-u)(?:[\x20-\x7e]\x00){16,}").unwrap(),
        }
    }

    fn rule_index(&self, id: &str) -> usize {
        self.rules
            .iter()
            .position(|r| r.id == id)
            .expect("derived rule exists")
    }

    pub fn add(&mut self, rule: usize, value: String, location: Location) {
        self.findings
            .entry((rule, value.clone()))
            .or_insert_with(|| Finding {
                rule,
                value,
                locations: BTreeSet::new(),
            })
            .locations
            .insert(location);
    }

    pub fn add_key_file(&mut self, path: &str) {
        let rule = self.rule_index("keyfile");
        self.add(
            rule,
            path.to_string(),
            Location {
                path: path.to_string(),
                line: None,
            },
        );
    }

    /// Scans raw bytes, plus the UTF-16 strings inside them (AndroidManifest, resources.arsc).
    pub fn scan_bytes(&mut self, bytes: &[u8], path: &str, with_lines: bool) {
        self.scan_text(bytes, path, with_lines);
        let wide: Vec<u8> = self
            .utf16
            .find_iter(bytes)
            .flat_map(|m| {
                m.as_bytes()
                    .iter()
                    .copied()
                    .filter(|b| *b != 0)
                    .chain(*b"\n")
            })
            .collect();
        if !wide.is_empty() {
            self.scan_text(&wide, path, false);
        }
    }

    fn scan_text(&mut self, text: &[u8], path: &str, with_lines: bool) {
        let mut hits = Vec::new();
        for (index, rule) in self.rules.iter().enumerate() {
            let Some(re) = &rule.pattern else { continue };
            let mut from = 0;
            while let Some(m) = re.find_at(text, from) {
                if !rule.boundary_ok(text, m.start(), m.end()) {
                    from = m.start() + 1;
                    continue;
                }
                from = m.end();
                let value = String::from_utf8_lossy(m.as_bytes()).into_owned();
                let context = &text[m.start()..text.len().min(m.start() + 7000)];
                hits.push((index, value, m.start(), context.to_vec()));
            }
        }
        for (index, value, start, context) in hits {
            let Some(rule) = self.classify(index, &value) else {
                continue;
            };
            if looks_fake(&self.rules[rule], &value, &context) {
                continue;
            }
            let line =
                with_lines.then(|| text[..start].iter().filter(|b| **b == b'\n').count() + 1);
            self.add(
                rule,
                value,
                Location {
                    path: path.to_string(),
                    line,
                },
            );
        }
    }

    /// A JWT only counts when it is a Supabase key; its role decides how bad it is.
    fn classify(&self, index: usize, value: &str) -> Option<usize> {
        if self.rules[index].id != "jwt" {
            return Some(index);
        }
        let payload = value.split('.').nth(1)?;
        let json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?)
                .ok()?;
        let role = json.get("role")?.as_str()?;
        let supabase = json.get("ref").is_some()
            || json
                .get("iss")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.contains("supabase"));
        match role {
            "service_role" => Some(self.rule_index("sbservice")),
            "anon" if supabase => Some(self.rule_index("sbanon")),
            _ => None,
        }
    }
}

fn mask(rule: &Rule, value: &str) -> String {
    if rule.plain {
        return value.to_string();
    }
    if rule.id == "pem" {
        let end = value.find("KEY-----").map_or(value.len(), |i| i + 8);
        return format!("{} …", &value[..end]);
    }
    let prefix = MASK_PREFIX.find(value).map_or_else(
        || value.chars().take(4).collect(),
        |m| m.as_str().to_string(),
    );
    let tail: String = value
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}…{tail}")
}

fn looks_fake(rule: &Rule, value: &str, context: &[u8]) -> bool {
    if rule.id == "pem" {
        let context = String::from_utf8_lossy(context);
        return KNOWN_LIBRARY_KEYS.iter().any(|k| context.contains(k));
    }
    if rule.plain {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    if lower.contains("example")
        || lower.contains("xxxx")
        || [
            "your_api",
            "your-api",
            "yourapi",
            "your_key",
            "your-key",
            "yourkey",
            "your_secret",
            "your-secret",
            "yoursecret",
        ]
        .iter()
        .any(|p| lower.contains(p))
    {
        return true;
    }
    let tail: BTreeSet<char> = value.chars().rev().take(16).collect();
    tail.len() < 6
}
