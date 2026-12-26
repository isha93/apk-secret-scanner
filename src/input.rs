use std::fs::{self, File};
use std::io::{Cursor, Read, Seek};
use std::path::Path;

use ignore::WalkBuilder;

use crate::scan::Scanner;

const ARCHIVES: [&str; 6] = ["apk", "aab", "xapk", "apks", "ipa", "zip"];
const MEDIA: [&str; 17] = [
    "png", "webp", "jpg", "jpeg", "gif", "mp3", "mp4", "m4a", "ogg", "wav", "ttf", "otf", "woff",
    "woff2", "heic", "avif", "ico",
];
const SKIPPED_DIRS: [&str; 3] = [".git", "node_modules", "Pods"];
const MAX_PLAIN_FILE: u64 = 50 << 20;
const MAX_ENTRY: u64 = 1 << 30;

fn extension(name: &str) -> String {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// `.env`, keystores and certificates that rarely belong in an app or repo.
pub fn is_key_file(name: &str) -> bool {
    let file = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    if file == "debug.keystore"
        || file.ends_with(".example")
        || file.ends_with(".sample")
        || file.ends_with(".template")
    {
        return false;
    }
    file.starts_with(".env")
        || ["jks", "keystore", "p12", "pfx"].contains(&extension(&file).as_str())
}

pub fn scan_path(scanner: &mut Scanner, path: &Path) -> std::io::Result<()> {
    if path.is_dir() {
        scan_dir(scanner, path);
        Ok(())
    } else {
        let display = path.display().to_string();
        scan_file(scanner, path, &display)
    }
}

fn scan_dir(scanner: &mut Scanner, root: &Path) {
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .require_git(false)
        .filter_entry(|e| !SKIPPED_DIRS.contains(&e.file_name().to_string_lossy().as_ref()))
        .build();
    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let path = entry.path();
        let display = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if scan_file(scanner, path, &display).is_err() {
            scanner.stats.unreadable += 1;
        }
    }
}

fn scan_file(scanner: &mut Scanner, path: &Path, display: &str) -> std::io::Result<()> {
    let ext = extension(display);
    if ARCHIVES.contains(&ext.as_str()) {
        return scan_archive(scanner, File::open(path)?, display, 0);
    }
    if is_key_file(display) {
        scanner.add_key_file(display);
    }
    if MEDIA.contains(&ext.as_str()) || fs::metadata(path)?.len() > MAX_PLAIN_FILE {
        scanner.stats.skipped += 1;
        return Ok(());
    }
    let bytes = fs::read(path)?;
    let text = !bytes[..bytes.len().min(8192)].contains(&0);
    scanner.scan_bytes(&bytes, display, text);
    scanner.stats.files += 1;
    Ok(())
}

fn scan_archive<R: Read + Seek>(
    scanner: &mut Scanner,
    reader: R,
    display: &str,
    depth: u8,
) -> std::io::Result<()> {
    let mut archive = zip::ZipArchive::new(reader).map_err(std::io::Error::other)?;
    if archive.file_names().any(|n| n.contains(".app/SC_Info/")) {
        scanner.stats.encrypted_ipa = true;
    }
    for i in 0..archive.len() {
        let mut entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(_) => {
                scanner.stats.unreadable += 1;
                continue;
            }
        };
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        let path = format!("{display}!/{name}");
        let ext = extension(&name);
        if is_key_file(&name) {
            scanner.add_key_file(&path);
        }
        if MEDIA.contains(&ext.as_str()) || entry.size() > MAX_ENTRY {
            scanner.stats.skipped += 1;
            continue;
        }
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        if entry.read_to_end(&mut bytes).is_err() {
            scanner.stats.unreadable += 1;
            continue;
        }
        drop(entry);
        if ext == "apk" && depth == 0 {
            if scan_archive(scanner, Cursor::new(bytes), &path, depth + 1).is_err() {
                scanner.stats.unreadable += 1;
            }
            continue;
        }
        scanner.scan_bytes(&bytes, &path, false);
        scanner.stats.files += 1;
    }
    Ok(())
}
