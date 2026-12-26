use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

// Fake keys are assembled from pieces so no full key-shaped string sits in the source.
fn stripe_live() -> String {
    ["sk_", "live_", "C0ntohPalsu51HxQ7bKm9Zt"].concat()
}
fn google_key() -> String {
    ["AI", "za", "SyC0ntohPalsuBuatLaporan_Qw7Rt2Yp9L"].concat()
}
fn supabase_jwt(role: &str) -> String {
    let part = |v: &str| URL_SAFE_NO_PAD.encode(v);
    [
        part(r#"{"alg":"HS256"}"#),
        part(&format!(
            r#"{{"iss":"supabase","ref":"contohcontohcontohab","role":"{role}"}}"#
        )),
        "c0nt0hTandaTanganPalsu_9fQz".into(),
    ]
    .join(".")
}
fn utf16(s: &str) -> Vec<u8> {
    s.bytes().flat_map(|b| [b, 0]).collect()
}

fn zip_bytes(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut buf);
        for (name, data) in entries {
            zip.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }
    buf.into_inner()
}

fn run(dir: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_apk-secret-scanner"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

fn json(dir: &Path, args: &[&str]) -> (i32, Value) {
    let mut all = vec!["--format", "json"];
    all.extend_from_slice(args);
    let (code, out) = run(dir, &all);
    (code, serde_json::from_str(&out).unwrap())
}

fn rules_of(report: &Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn finds_secret_in_source_with_line_and_masks_it() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("Config.kt"),
        format!("package app\n\nval key = \"{}\"\n", stripe_live()),
    )
    .unwrap();

    let (code, report) = json(dir.path(), &["."]);

    assert_eq!(code, 1);
    assert_eq!(report["counts"]["critical"], 1);
    assert_eq!(report["level"]["value"], 0);
    let finding = &report["findings"][0];
    assert_eq!(finding["rule"], "stripe");
    assert_eq!(finding["locations"][0]["path"], "Config.kt");
    assert_eq!(finding["locations"][0]["line"], 3);
    assert_eq!(finding["masked"], "sk_live_…m9Zt");
    assert!(!report.to_string().contains(&stripe_live()));
}

#[test]
fn scans_apk_entries_utf16_strings_and_supabase_roles() {
    let dir = tempfile::tempdir().unwrap();
    let mut arsc = b"RES\0".to_vec();
    arsc.extend(utf16(&stripe_live()));
    let apk = zip_bytes(&[
        ("AndroidManifest.xml", b"manifest".to_vec()),
        (
            "classes.dex",
            format!("dex\0{}\0", google_key()).into_bytes(),
        ),
        ("resources.arsc", arsc),
        (
            "assets/index.android.bundle",
            format!(
                "var a=\"{}\",b=\"{}\"",
                supabase_jwt("service_role"),
                supabase_jwt("anon")
            )
            .into_bytes(),
        ),
        ("res/drawable/logo.png", stripe_live().into_bytes()),
    ]);
    fs::write(dir.path().join("app.apk"), apk).unwrap();

    let (code, report) = json(dir.path(), &["app.apk"]);

    assert_eq!(code, 1);
    let mut rules = rules_of(&report);
    rules.sort();
    assert_eq!(rules, ["gkey", "sbanon", "sbservice", "stripe"]);
    let stripe = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "stripe")
        .unwrap();
    assert_eq!(stripe["locations"][0]["path"], "app.apk!/resources.arsc");
}

#[test]
fn opens_apks_nested_in_xapk() {
    let dir = tempfile::tempdir().unwrap();
    let inner = zip_bytes(&[("classes.dex", stripe_live().into_bytes())]);
    fs::write(
        dir.path().join("app.xapk"),
        zip_bytes(&[("base.apk", inner)]),
    )
    .unwrap();

    let (_, report) = json(dir.path(), &["app.xapk"]);

    assert_eq!(
        report["findings"][0]["locations"][0]["path"],
        "app.xapk!/base.apk!/classes.dex"
    );
}

#[test]
fn skips_placeholders_and_example_env_files() {
    let dir = tempfile::tempdir().unwrap();
    let placeholder = ["sk_", "live_", "xxxxxxxxxxxxxxxxxxxxxxxx"].concat();
    let repeated = ["sk_", "live_", "abababababababababababab"].concat();
    fs::write(
        dir.path().join("README.md"),
        format!("{placeholder}\n{repeated}\n"),
    )
    .unwrap();
    fs::write(dir.path().join(".env.example"), "API_KEY=\n").unwrap();
    fs::write(dir.path().join("debug.keystore"), "x").unwrap();

    let (code, report) = json(dir.path(), &["."]);

    assert_eq!(code, 0);
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
    assert_eq!(report["level"]["value"], 3);
}

#[test]
fn flags_env_files_and_keystores() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(".env"), "DEBUG=1\n").unwrap();
    fs::write(dir.path().join("release.jks"), "x").unwrap();

    let (code, report) = json(dir.path(), &["."]);

    assert_eq!(code, 0, "review findings do not fail by default");
    assert_eq!(report["counts"]["review"], 2);
    assert_eq!(run(dir.path(), &["--fail-on", "review"]).0, 1);
}

#[test]
fn respects_telegram_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let token = ["123456789", ":AA", "Fq0ntohPalsuTokenBotTelegram12345"].concat();
    fs::write(
        dir.path().join("a.txt"),
        format!("t={token}\nlonger=99{token}\n"),
    )
    .unwrap();

    let (_, report) = json(dir.path(), &["."]);

    let lines: Vec<&Value> = report["findings"][0]["locations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| &l["line"])
        .collect();
    assert_eq!(rules_of(&report), ["telegram"]);
    assert_eq!(lines, [&Value::from(1)]);
}

#[test]
fn ignore_file_acknowledges_findings_and_levels_up() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.kt"), google_key()).unwrap();
    let (_, before) = json(dir.path(), &["."]);
    assert_eq!(before["level"]["value"], 2);
    let fingerprint = before["findings"][0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(fingerprint.len(), 12);

    fs::write(
        dir.path().join(".secret-scanner-ignore"),
        format!("# dibatasi ke package app\n{fingerprint}  # gkey\n"),
    )
    .unwrap();
    let (code, after) = json(dir.path(), &["."]);

    assert_eq!(code, 0);
    assert_eq!(after["level"]["value"], 3);
    assert_eq!(after["counts"]["acknowledged"], 1);
}

#[test]
fn sarif_and_markdown_outputs() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("Keys.swift"),
        format!("let k = \"{}\"\n", stripe_live()),
    )
    .unwrap();

    let (_, sarif) = run(dir.path(), &["-f", "sarif"]);
    let sarif: Value = serde_json::from_str(&sarif).unwrap();
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["ruleId"], "stripe");
    assert_eq!(result["level"], "error");
    assert_eq!(
        result["locations"][0]["physicalLocation"]["region"]["startLine"],
        1
    );

    let (_, md) = run(dir.path(), &["-f", "markdown"]);
    assert!(md.starts_with("<!-- apk-secret-scanner -->"));
    assert!(md.contains("**LV 0 · Bocor**"));
    assert!(!md.contains(&stripe_live()));
}

#[test]
fn rules_match_the_web_demo() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rules: Vec<Value> =
        serde_json::from_str(&fs::read_to_string(root.join("rules/rules.json")).unwrap()).unwrap();
    let mut cli: Vec<String> = rules
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    let html = fs::read_to_string(root.join("index.html")).unwrap();
    let mut web: Vec<String> = regex::Regex::new(r"\{id:'([a-z]+)'")
        .unwrap()
        .captures_iter(&html)
        .map(|c| c[1].to_string())
        .collect();
    cli.sort();
    web.sort();
    assert_eq!(
        cli, web,
        "rules/rules.json and index.html must list the same rules"
    );
}
