use std::collections::BTreeSet;
use std::fmt::Write;

use serde_json::{Value, json};

use crate::rules::{Rule, Severity};
use crate::scan::{Finding, Scanner};

pub const MARKER: &str = "<!-- apk-secret-scanner -->";
const LEVELS: [(&str, &str); 4] = [
    ("Bocor", "Masih ada secret yang harus diganti sekarang."),
    (
        "Waspada",
        "Secret yang bahaya udah beres. Sisa yang perlu dicek.",
    ),
    (
        "Rapi",
        "Tinggal pastiin aturan di belakang key yang normal, lalu tandai di file ignore.",
    ),
    (
        "Terkunci",
        "Nggak ada temuan yang terbuka. Jaga terus di CI biar nggak turun level.",
    ),
];

pub struct Item<'a> {
    pub rule: &'a Rule,
    pub finding: &'a Finding,
    pub fingerprint: String,
    pub masked: String,
}

pub struct Report<'a> {
    pub open: [Vec<Item<'a>>; 3],
    pub acknowledged: Vec<Item<'a>>,
    pub warnings: Vec<String>,
    pub files: usize,
}

impl<'a> Report<'a> {
    pub fn new(scanner: &'a Scanner, ignored: &BTreeSet<String>) -> Self {
        let mut open: [Vec<Item>; 3] = Default::default();
        let mut acknowledged = Vec::new();
        for finding in scanner.findings.values() {
            let rule = &scanner.rules[finding.rule];
            let item = Item {
                rule,
                finding,
                fingerprint: finding.fingerprint(rule),
                masked: finding.masked(rule),
            };
            if ignored.contains(&item.fingerprint) {
                acknowledged.push(item);
            } else {
                open[rule.severity as usize].push(item);
            }
        }
        let stats = &scanner.stats;
        let mut warnings = Vec::new();
        if stats.encrypted_ipa {
            warnings.push("IPA ini terenkripsi dari App Store, jadi isi binary-nya nggak kebaca. Pakai IPA hasil build sendiri.".to_string());
        }
        if stats.unreadable > 0 {
            warnings.push(format!(
                "{} file nggak bisa dibuka, jadi belum dicek.",
                stats.unreadable
            ));
        }
        Report {
            open,
            acknowledged,
            warnings,
            files: stats.files,
        }
    }

    pub fn count(&self, severity: Severity) -> usize {
        self.open[severity as usize].len()
    }

    pub fn level(&self) -> usize {
        Severity::ALL
            .iter()
            .position(|s| self.count(*s) > 0)
            .unwrap_or(3)
    }

    pub fn title(&self) -> String {
        match (self.count(Severity::Critical), self.count(Severity::Review)) {
            (0, 0) => "Nggak ada secret yang harus diganti".to_string(),
            (0, n) => format!("{n} hal perlu kamu cek"),
            (n, _) => format!("{n} secret harus diganti sekarang"),
        }
    }

    fn next_quest(&self) -> String {
        match self.level() {
            0 => format!(
                "Beresin {} temuan 🔴 buat naik ke LV 1.",
                self.count(Severity::Critical)
            ),
            1 => format!(
                "Beresin {} temuan 🟠 buat naik ke LV 2.",
                self.count(Severity::Review)
            ),
            2 => format!(
                "Cek aturan di belakang {} temuan 🔵, lalu tambahin fingerprint-nya ke `.secret-scanner-ignore` buat naik ke LV 3.",
                self.count(Severity::Normal)
            ),
            _ => "Semua beres. Pasang scanner ini di CI biar nggak turun level.".to_string(),
        }
    }

    fn locations(item: &Item, limit: usize) -> String {
        let all: Vec<String> = item
            .finding
            .locations
            .iter()
            .map(|l| match l.line {
                Some(line) => format!("{}:{line}", l.path),
                None => l.path.clone(),
            })
            .collect();
        let mut text = all
            .iter()
            .take(limit)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if all.len() > limit {
            let _ = write!(text, " dan {} lokasi lain", all.len() - limit);
        }
        text
    }

    pub fn text(&self, color: bool) -> String {
        let paint = |code: &str, s: &str| {
            if color {
                format!("\x1b[{code}m{s}\x1b[0m")
            } else {
                s.to_string()
            }
        };
        let codes = ["1;31", "1;33", "1;34"];
        let lv = self.level();
        let mut out = String::new();
        let _ = writeln!(out, "\n{}", paint("1", &self.title()));
        let _ = writeln!(out, "{} file dicek.", self.files);
        for w in &self.warnings {
            let _ = writeln!(out, "! {w}");
        }
        let _ = writeln!(out);
        let counts: Vec<String> = Severity::ALL
            .iter()
            .map(|s| {
                paint(
                    codes[*s as usize],
                    &format!("{} {}", self.count(*s), s.short_title()),
                )
            })
            .collect();
        let _ = writeln!(out, "  {}", counts.join("   "));
        let ladder: Vec<String> = (0..4)
            .map(|i| {
                if i == lv {
                    paint("1;7", &format!(" LV {i} {} ", LEVELS[i].0))
                } else {
                    format!("LV {i}")
                }
            })
            .collect();
        let _ = writeln!(out, "\n  {}", ladder.join(" → "));
        let _ = writeln!(out, "  {}\n  Quest: {}", LEVELS[lv].1, self.next_quest());
        for severity in Severity::ALL {
            let items = &self.open[severity as usize];
            if items.is_empty() {
                continue;
            }
            let _ = writeln!(
                out,
                "\n{}",
                paint(
                    codes[severity as usize],
                    &format!("━━ {} ({})", severity.title(), items.len())
                )
            );
            for item in items {
                let _ = writeln!(out, "\n  {}  {}", paint("1", &item.rule.name), item.masked);
                let _ = writeln!(out, "  di {}", Self::locations(item, 3));
                let _ = writeln!(out, "  {}", item.rule.impact);
                for (i, step) in item.rule.fix.iter().enumerate() {
                    let _ = writeln!(out, "    {}. {step}", i + 1);
                }
                let _ = writeln!(out, "  fingerprint {}", item.fingerprint);
            }
        }
        if !self.acknowledged.is_empty() {
            let _ = writeln!(
                out,
                "\n{} temuan udah ditandai beres di file ignore.",
                self.acknowledged.len()
            );
        }
        out
    }

    pub fn markdown(&self) -> String {
        let lv = self.level();
        let mut out = format!(
            "{MARKER}\n## {} {}\n\n",
            ["🔴", "🟠", "🔵", "🟢"][lv],
            self.title()
        );
        let ladder: Vec<String> = (0..4)
            .map(|i| {
                if i == lv {
                    format!("**LV {i} · {}**", LEVELS[i].0)
                } else {
                    format!("LV {i}")
                }
            })
            .collect();
        let _ = writeln!(out, "{}\n", ladder.join(" → "));
        let _ = writeln!(out, "{} **Quest:** {}\n", LEVELS[lv].1, self.next_quest());
        let _ = writeln!(
            out,
            "| 🔴 Ganti sekarang | 🟠 Perlu dicek | 🔵 Normal di app | ✅ Udah beres |\n|:-:|:-:|:-:|:-:|"
        );
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |\n",
            self.count(Severity::Critical),
            self.count(Severity::Review),
            self.count(Severity::Normal),
            self.acknowledged.len()
        );
        for w in &self.warnings {
            let _ = writeln!(out, "> [!WARNING]\n> {w}\n");
        }
        for severity in Severity::ALL {
            let items = &self.open[severity as usize];
            if items.is_empty() {
                continue;
            }
            let _ = writeln!(
                out,
                "### {} {}\n{}\n",
                severity.emoji(),
                severity.title(),
                severity.subtitle()
            );
            for item in items {
                let open = if severity == Severity::Critical {
                    " open"
                } else {
                    ""
                };
                let _ = writeln!(
                    out,
                    "<details{open}><summary><b>{}</b> <code>{}</code></summary>\n",
                    item.rule.name, item.masked
                );
                let _ = writeln!(
                    out,
                    "Lokasi: `{}`\n\n{}\n",
                    Self::locations(item, 5),
                    item.rule.impact
                );
                for (i, step) in item.rule.fix.iter().enumerate() {
                    let _ = writeln!(out, "{}. {step}", i + 1);
                }
                let _ = writeln!(out, "\nFingerprint: `{}`\n</details>\n", item.fingerprint);
            }
        }
        let _ = writeln!(
            out,
            "<sub>{} file dicek oleh <a href=\"https://github.com/isha93/apk-secret-scanner\">apk-secret-scanner</a>. Nilai key disamarkan.</sub>",
            self.files
        );
        out
    }

    fn item_json(item: &Item, acknowledged: bool) -> Value {
        json!({
            "fingerprint": item.fingerprint,
            "rule": item.rule.id,
            "severity": item.rule.severity.key(),
            "name": item.rule.name,
            "masked": item.masked,
            "locations": item.finding.locations.iter().map(|l| json!({"path": l.path, "line": l.line})).collect::<Vec<_>>(),
            "impact": item.rule.impact,
            "fix": item.rule.fix,
            "acknowledged": acknowledged,
        })
    }

    pub fn json(&self) -> Value {
        let lv = self.level();
        let mut findings: Vec<Value> = self
            .open
            .iter()
            .flatten()
            .map(|i| Self::item_json(i, false))
            .collect();
        findings.extend(self.acknowledged.iter().map(|i| Self::item_json(i, true)));
        json!({
            "tool": "apk-secret-scanner",
            "version": env!("CARGO_PKG_VERSION"),
            "title": self.title(),
            "level": {"value": lv, "name": LEVELS[lv].0},
            "counts": {
                "critical": self.count(Severity::Critical),
                "review": self.count(Severity::Review),
                "normal": self.count(Severity::Normal),
                "acknowledged": self.acknowledged.len(),
            },
            "files": self.files,
            "warnings": self.warnings,
            "findings": findings,
        })
    }

    pub fn sarif(&self, rules: &[Rule]) -> Value {
        let level = |s: Severity| match s {
            Severity::Critical => "error",
            Severity::Review => "warning",
            Severity::Normal => "note",
        };
        let sarif_rules: Vec<Value> = rules
            .iter()
            .filter(|r| r.id != "jwt")
            .map(|r| {
                json!({
                    "id": r.id,
                    "name": r.name,
                    "shortDescription": {"text": r.name},
                    "fullDescription": {"text": r.impact},
                    "help": {"text": r.fix.join("\n"), "markdown": r.fix.iter().enumerate().map(|(i, f)| format!("{}. {f}", i + 1)).collect::<Vec<_>>().join("\n")},
                    "defaultConfiguration": {"level": level(r.severity)},
                    "properties": {"tags": ["security", "secret"], "security-severity": (["9.0", "5.0", "2.0"][r.severity as usize])},
                })
            })
            .collect();
        let results: Vec<Value> = self
            .open
            .iter()
            .flatten()
            .flat_map(|item| {
                item.finding.locations.iter().map(move |l| {
                    let (uri, inner) = l
                        .path
                        .split_once("!/")
                        .map_or((l.path.as_str(), None), |(a, b)| (a, Some(b)));
                    let mut message =
                        format!("{}: {}. {}", item.rule.name, item.masked, item.rule.impact);
                    if let Some(inner) = inner {
                        let _ = write!(message, " (di dalam {inner})");
                    }
                    let mut location = json!({"artifactLocation": {"uri": uri}});
                    if let Some(line) = l.line {
                        location["region"] = json!({"startLine": line});
                    }
                    json!({
                        "ruleId": item.rule.id,
                        "level": level(item.rule.severity),
                        "message": {"text": message},
                        "locations": [{"physicalLocation": location}],
                        "partialFingerprints": {"secretFingerprint/v1": item.fingerprint},
                    })
                })
            })
            .collect();
        json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "apk-secret-scanner",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/isha93/apk-secret-scanner",
                    "rules": sarif_rules,
                }},
                "results": results,
            }],
        })
    }
}
