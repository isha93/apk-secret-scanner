use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;

const RULES_JSON: &str = include_str!("../rules/rules.json");

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Critical = 0,
    Review = 1,
    Normal = 2,
}

impl Severity {
    pub const ALL: [Severity; 3] = [Severity::Critical, Severity::Review, Severity::Normal];

    fn from_index(index: u8) -> Severity {
        match index {
            0 => Severity::Critical,
            1 => Severity::Review,
            _ => Severity::Normal,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::Review => "review",
            Severity::Normal => "normal",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Severity::Critical => "Ganti sekarang",
            Severity::Review => "Perlu dicek",
            Severity::Normal => "Normal, asal aturannya bener",
        }
    }

    pub fn short_title(self) -> &'static str {
        match self {
            Severity::Critical => "Ganti sekarang",
            Severity::Review => "Perlu dicek",
            Severity::Normal => "Normal di app",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            Severity::Critical => "Secret ini nggak boleh ada di app. Anggap udah bocor.",
            Severity::Review => "Belum tentu bahaya, tapi biasanya nggak perlu ada di app.",
            Severity::Normal => "Boleh ada di app. Yang harus dicek pengaturan di belakangnya.",
        }
    }

    pub fn emoji(self) -> &'static str {
        match self {
            Severity::Critical => "🔴",
            Severity::Review => "🟠",
            Severity::Normal => "🔵",
        }
    }
}

#[derive(Deserialize)]
struct RuleDef {
    id: String,
    severity: Option<u8>,
    name: Option<String>,
    pattern: Option<String>,
    impact: Option<String>,
    fix: Option<Vec<String>>,
    rotate: Option<String>,
    rotate_move: Option<String>,
    #[serde(default)]
    plain: bool,
    not_before: Option<String>,
    not_after: Option<String>,
}

pub struct Rule {
    pub id: String,
    pub severity: Severity,
    pub name: String,
    pub impact: String,
    pub fix: Vec<String>,
    /// The value is public by design (a URL or a file path), so it is shown unmasked.
    pub plain: bool,
    pub pattern: Option<Regex>,
    not_before: Option<Regex>,
    not_after: Option<Regex>,
}

impl Rule {
    /// Checks the byte before and after a match, standing in for look-around.
    pub fn boundary_ok(&self, text: &[u8], start: usize, end: usize) -> bool {
        let before = start.checked_sub(1).map(|i| &text[i..=i]);
        let after = text.get(end..end + 1);
        let hits = |re: &Option<Regex>, byte: Option<&[u8]>| matches!((re, byte), (Some(re), Some(b)) if re.is_match(b));
        !hits(&self.not_before, before) && !hits(&self.not_after, after)
    }
}

fn rotate_steps(place: &str, move_step: Option<&str>) -> Vec<String> {
    vec![
        format!(
            "Matiin key ini di {place}, terus bikin yang baru. Hapus dari kode aja nggak cukup, karena versi lama app udah kesebar."
        ),
        move_step
            .unwrap_or("Pindahin pemanggilannya ke server kamu. App cukup manggil server itu.")
            .to_string(),
        "Rilis versi baru, lalu cek tagihan dan log pemakaian buat aktivitas aneh.".to_string(),
    ]
}

fn compile(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(50 << 20)
        .build()
        .unwrap_or_else(|e| panic!("invalid rule pattern {pattern}: {e}"))
}

pub fn load() -> Vec<Rule> {
    let defs: Vec<RuleDef> = serde_json::from_str(RULES_JSON).expect("rules.json is valid");
    defs.into_iter()
        .map(|d| {
            let fix = match (&d.fix, &d.rotate) {
                (Some(fix), _) => fix.clone(),
                (None, Some(place)) => rotate_steps(place, d.rotate_move.as_deref()),
                (None, None) => Vec::new(),
            };
            Rule {
                severity: Severity::from_index(d.severity.unwrap_or(2)),
                name: d.name.unwrap_or_else(|| d.id.clone()),
                impact: d.impact.unwrap_or_default(),
                fix,
                plain: d.plain,
                pattern: d.pattern.as_deref().map(compile),
                not_before: d.not_before.as_deref().map(compile),
                not_after: d.not_after.as_deref().map(compile),
                id: d.id,
            }
        })
        .collect()
}
