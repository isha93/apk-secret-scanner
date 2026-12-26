# Kontribusi

Makasih udah mau bantu.

## Struktur

| Path | Isi |
|---|---|
| `rules/rules.json` | Semua aturan deteksi. Sumber utama buat CLI dan Action. |
| `src/` | CLI Rust: `rules.rs` (muat aturan), `scan.rs` (cocokin pola, saring yang palsu), `input.rs` (folder dan arsip), `report.rs` (text, Markdown, JSON, SARIF, level). |
| `action.yml` | GitHub Action. |
| `skills/apk-secret-scanner/` | Agent Skill buat Claude Code dan Codex. |
| `index.html` | Demo browser, satu file tanpa build step. |

## Nambah aturan deteksi

1. Tambah satu objek di `rules/rules.json`:

   ```json
   {"id": "contoh", "severity": 0, "name": "Nama yang dibaca manusia",
    "pattern": "pola_[A-Za-z0-9]{32}",
    "impact": "Apa yang bisa dilakuin orang kalau punya key ini.",
    "rotate": "dashboard Layanan"}
   ```

   - `severity`: `0` Ganti sekarang, `1` Perlu dicek, `2` Normal di app.
   - `rotate` ngisi langkah benerin standar buat secret yang harus diganti. Kalau langkahnya beda, pakai `fix` berisi daftar langkah.
   - Pola pakai sintaks crate `regex` tanpa look-around. Buat batas karakter, pakai `not_before` dan `not_after` (contohnya lihat aturan `telegram`).
   - Pola harus punya prefix yang khas. Pola yang cuma "32 karakter acak" bakal banyak alarm palsu.
   - Tulis `impact` dan `fix` dalam bahasa sehari-hari, pendek, dan bilang dampaknya.

2. Tambah aturan yang sama ke array `R` di `index.html` biar demo browser ikut kenal. `cargo test` gagal kalau dua daftar ini beda.

3. Tambah tes di `tests/cli.rs`.

## Jangan taruh key asli

Jangan pernah commit key asli, termasuk yang udah dimatiin. Di tes, rakit key palsu dari potongan string (lihat `stripe_live()` di `tests/cli.rs`) supaya push protection GitHub dan secret scanner lain nggak salah tangkap.

## Ngetes

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Buat demo browser: buka `index.html`, tarik APK yang kamu build sendiri dengan key dummy, dan pastiin temuannya muncul di kelompok yang benar.

## Pull request

- Satu PR untuk satu perubahan.
- Ceritain di deskripsi: key apa, kenapa kelompoknya itu, dan gimana kamu ngetesnya.
