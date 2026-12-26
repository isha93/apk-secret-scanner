use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use apk_secret_scanner::input;
use apk_secret_scanner::report::Report;
use apk_secret_scanner::rules::Severity;
use apk_secret_scanner::scan::Scanner;
use clap::{Parser, ValueEnum};

const DEFAULT_IGNORE_FILE: &str = ".secret-scanner-ignore";

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Markdown,
    Json,
    Sarif,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    Critical,
    Review,
    Any,
    None,
}

/// Cari API key dan secret yang bocor di folder repo, APK, AAB, XAPK, atau IPA.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Folder atau file yang dicek.
    #[arg(default_value = ".")]
    paths: Vec<PathBuf>,

    /// Bentuk laporan.
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Tulis laporan ke file, bukan ke layar.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Kapan exit code jadi 1.
    #[arg(long, value_enum, default_value_t = FailOn::Critical)]
    fail_on: FailOn,

    /// File berisi fingerprint temuan yang udah dicek. Default: .secret-scanner-ignore kalau ada.
    #[arg(long)]
    ignore_file: Option<PathBuf>,

    /// Matiin warna di output text.
    #[arg(long)]
    no_color: bool,

    /// Tampilkan semua aturan lalu keluar.
    #[arg(long)]
    list_rules: bool,
}

fn read_ignore(path: Option<&Path>) -> Result<BTreeSet<String>, String> {
    let (path, required) = match path {
        Some(p) => (p.to_path_buf(), true),
        None => (PathBuf::from(DEFAULT_IGNORE_FILE), false),
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(text
            .lines()
            .filter_map(|l| l.split('#').next())
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()),
        Err(_) if !required => Ok(BTreeSet::new()),
        Err(e) => Err(format!("nggak bisa baca {}: {e}", path.display())),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut scanner = Scanner::new();

    if cli.list_rules {
        for rule in scanner.rules.iter().filter(|r| r.id != "jwt") {
            println!("{} {:<10} {}", rule.severity.emoji(), rule.id, rule.name);
        }
        return ExitCode::SUCCESS;
    }

    let ignored = match read_ignore(cli.ignore_file.as_deref()) {
        Ok(set) => set,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    for path in &cli.paths {
        if let Err(e) = input::scan_path(&mut scanner, path) {
            eprintln!("error: {}: {e}", path.display());
            return ExitCode::from(2);
        }
    }

    let report = Report::new(&scanner, &ignored);
    let forced = std::env::var("CLICOLOR_FORCE").is_ok_and(|v| v != "0");
    let color = !cli.no_color
        && cli.output.is_none()
        && std::env::var_os("NO_COLOR").is_none()
        && (forced || std::io::stdout().is_terminal());
    let body = match cli.format {
        Format::Text => report.text(color),
        Format::Markdown => report.markdown(),
        Format::Json => serde_json::to_string_pretty(&report.json()).unwrap(),
        Format::Sarif => serde_json::to_string_pretty(&report.sarif(&scanner.rules)).unwrap(),
    };
    match &cli.output {
        Some(path) => {
            if let Err(e) = std::fs::write(path, body) {
                eprintln!("error: {}: {e}", path.display());
                return ExitCode::from(2);
            }
        }
        None => println!("{body}"),
    }

    let failing = match cli.fail_on {
        FailOn::Critical => report.count(Severity::Critical),
        FailOn::Review => report.count(Severity::Critical) + report.count(Severity::Review),
        FailOn::Any => Severity::ALL.iter().map(|s| report.count(*s)).sum(),
        FailOn::None => 0,
    };
    if failing > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
