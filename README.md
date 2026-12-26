<p align="center">
  <img src="docs/img/banner.svg" alt="APK Secret Scanner: temuin secret yang bocor, sebelum orang lain" width="100%">
</p>

<p align="center">
  <a href="https://github.com/isha93/apk-secret-scanner/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/isha93/apk-secret-scanner/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI"></a>
  <img src="https://img.shields.io/badge/dibuat_pakai-Rust-8a5200?style=for-the-badge&logo=rust" alt="Rust">
  <img src="https://img.shields.io/badge/GitHub-Action-0b1f4b?style=for-the-badge&logo=githubactions&logoColor=white" alt="GitHub Action">
  <img src="https://img.shields.io/badge/Agent-Skill-e0115f?style=for-the-badge" alt="Agent Skill">
  <img src="https://img.shields.io/github/license/isha93/apk-secret-scanner?style=for-the-badge&color=4b587a" alt="Lisensi">
</p>

<p align="center">
  <b>Banyak app keluar ke Play Store bawa secret key yang harusnya cuma ada di server.</b><br>
  Tool ini nyari key itu di repo dan di APK, ngasih tahu dampaknya, dan langkah benerinnya.<br>
  Jalan di laptop kamu, di tiap PR, dan bareng AI agent kamu.
</p>

<p align="center">
  <a href="#cli">CLI</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="#agent-skill">Agent Skill</a> ·
  <a href="https://isha93.github.io/apk-secret-scanner/">Demo di browser</a> ·
  <a href="#naik-level">Naik level</a>
</p>

---

## Tiga cara pakai, satu mesin

| | Buat apa | Mulai |
|---|---|---|
| ⌨️ **[CLI](#cli)** | Cek repo atau APK dari terminal sebelum rilis | `cargo install --git https://github.com/isha93/apk-secret-scanner` |
| 🤖 **[GitHub Action](#github-action)** | Jaga tiap PR. Laporan muncul di PR, build gagal kalau ada 🔴 | `uses: isha93/apk-secret-scanner@main` |
| 🧠 **[Agent Skill](#agent-skill)** | Claude Code atau Codex nge-scan, jelasin, dan bantu benerin sampai LV 3 | Copy `skills/apk-secret-scanner` |
| 🌐 **[Demo browser](https://isha93.github.io/apk-secret-scanner/)** | Coba cepat tanpa install. Tarik APK ke halaman, file nggak di-upload | Buka link-nya |

Semua pakai aturan yang sama di [`rules/rules.json`](rules/rules.json). Tes otomatis mastiin demo browser nggak ketinggalan.

## CLI

<p align="center"><img src="docs/img/cli.png" alt="Output CLI: 1 secret harus diganti sekarang, LV 0 Bocor, dengan langkah benerin" width="90%"></p>

```bash
# install (butuh Rust)
cargo install --git https://github.com/isha93/apk-secret-scanner --locked

# cek folder repo
apk-secret-scanner .

# cek hasil build, bisa sekaligus beberapa
apk-secret-scanner . app/build/outputs/apk/release/app-release.apk

# laporan buat mesin
apk-secret-scanner . -f json      # buat script
apk-secret-scanner . -f sarif     # buat GitHub code scanning
apk-secret-scanner . -f markdown  # buat komentar PR atau chat tim
```

Belum punya Rust? Download binary dari [Releases](https://github.com/isha93/apk-secret-scanner/releases) (Linux, macOS, Windows).

| Opsi | Default | Artinya |
|---|---|---|
| `-f, --format` | `text` | `text`, `markdown`, `json`, atau `sarif` |
| `-o, --output` | layar | Tulis laporan ke file |
| `--fail-on` | `critical` | Kapan exit code jadi 1: `critical`, `review`, `any`, `none` |
| `--ignore-file` | `.secret-scanner-ignore` | Fingerprint temuan yang udah kamu cek |
| `--list-rules` | | Tampilkan semua aturan |

Yang dibaca: folder (ngikutin `.gitignore`, lewatin `.git`, `node_modules`, `Pods`), **APK**, **AAB**, **XAPK**, **APKS**, **IPA**, dan ZIP. APK di dalam XAPK ikut dibuka. String UTF-16 di `AndroidManifest.xml` dan `resources.arsc` ikut dicek. APK 143 MB selesai di bawah satu detik.

## GitHub Action

<p align="center"><img src="docs/img/pr-comment.png" alt="Komentar bot di PR dengan level, jumlah temuan, dan langkah benerin" width="80%"></p>

```yaml
# .github/workflows/secret-scan.yml
name: Secret scan
on: [pull_request]

permissions:
  contents: read
  pull-requests: write   # buat nulis komentar di PR

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: isha93/apk-secret-scanner@main
        with:
          path: .
          fail-on: critical
```

Yang terjadi tiap PR:

- Laporan ditulis di **job summary**, dan sebagai **satu komentar di PR** yang diperbarui tiap push, bukan nambah komentar baru. PR yang bersih nggak dapat komentar.
- Build **gagal** kalau ada temuan di atas `fail-on`.
- Nilai key selalu disamarkan, jadi aman muncul di PR publik.

<details>
<summary><b>Cek APK hasil build juga</b></summary>

```yaml
      - run: ./gradlew assembleRelease
      - uses: isha93/apk-secret-scanner@main
        with:
          path: . app/build/outputs/apk/release/app-release.apk
```
</details>

<details>
<summary><b>Kirim ke GitHub code scanning (tab Security)</b></summary>

```yaml
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: isha93/apk-secret-scanner@main
        with:
          sarif: results.sarif
          fail-on: none
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```
</details>

| Input | Default | Artinya |
|---|---|---|
| `path` | `.` | Folder atau file, dipisah spasi |
| `fail-on` | `critical` | `critical`, `review`, `any`, `none` |
| `comment` | `true` | Tulis laporan di PR |
| `sarif` | | Path file SARIF |
| `ignore-file` | | Default `.secret-scanner-ignore` |
| `version` | | Tag release. Kosong = ikut ref action, atau build dari source |

Output: `level`, `critical`, `review`, `normal`, `report` (path Markdown).

## Agent Skill

Folder [`skills/apk-secret-scanner`](skills/apk-secret-scanner/SKILL.md) ngajarin AI agent cara pakai tool ini dengan bener. Agent bakal:

1. Nge-scan repo dan hasil build.
2. Ngelaporin level dan temuan pakai nilai yang udah disamarkan.
3. Bantu benerin: mindahin pemanggilan ke server atau edge function, ngeluarin key dari config build, ngebatasin Google key, ngecek RLS.
4. Nge-scan ulang dan nunjukin kamu naik ke level berapa.

Aturan kerasnya: agent nggak pernah nampilin key lengkap, nggak pernah nyoba key ke API penyedianya, dan nggak ngaku key udah di-rotate. Rotate tetap kerjaan kamu di dashboard.

```bash
# Claude Code
cp -r skills/apk-secret-scanner ~/.claude/skills/

# Codex
cp -r skills/apk-secret-scanner ~/.codex/skills/
```

Terus tinggal bilang: *"cek app ini ada key yang bocor nggak"*.

## Yang dicek

| | Kelompok | Contoh | Artinya |
|---|---|---|---|
| 🔴 | **Ganti sekarang** | Secret key Stripe live, server key Midtrans, secret key Xendit production, API key OpenAI / Anthropic, secret dan service-role key Supabase, private key, token GitHub / Slack / Telegram bot, API key SendGrid | Anggap udah bocor. Matiin, bikin baru, pindahin ke server. |
| 🟠 | **Perlu dicek** | Secret key Stripe test, access key ID AWS, client secret Google OAuth, file `.env` / `.jks` / `.keystore` / `.p12` | Belum tentu bahaya, tapi biasanya nggak perlu ada di app atau repo. |
| 🔵 | **Normal, asal aturannya bener** | API key Google / Firebase, publishable dan anon key Supabase, URL Supabase, Firebase Realtime Database, publishable key Stripe | Boleh ada di app. Yang ngejaga datamu adalah pembatasan key, RLS, dan Security Rules. |

Biar nggak penuh alarm palsu: JWT Supabase dibaca isinya buat bedain `service_role` dari `anon`, placeholder kayak `xxxx` dan `your_api_key` dibuang, `.env.example` dan `debug.keystore` dilewatin, dan key tes bawaan library dikenali.

## Naik level

<p align="center"><img src="docs/img/levels.svg" alt="Level 0 Bocor, Level 1 Waspada, Level 2 Rapi, Level 3 Terkunci" width="100%"></p>

Tiap laporan, di CLI, di PR, dan di demo browser, nunjukin level kamu dan quest berikutnya.

| Level | Kapan | Quest buat naik |
|---|---|---|
| **LV 0 · Bocor** | Ada 🔴 yang terbuka | Matiin key di dashboard penerbitnya, pindahin pemanggilannya ke server, rilis versi baru, cek tagihan. |
| **LV 1 · Waspada** | 🔴 beres, masih ada 🟠 | Hapus key test, client secret, dan file rahasia dari repo dan build rilis. |
| **LV 2 · Rapi** | Tinggal 🔵 | Batasi Google key, nyalain RLS, cek Firebase Rules. Lalu tandai temuannya. |
| **LV 3 · Terkunci** | Nggak ada temuan terbuka | Pasang Action-nya biar nggak turun level lagi. |

**Nandain temuan yang udah dicek.** Tiap temuan punya fingerprint, yaitu hash 12 karakter yang nggak ngebocorin apa pun soal key-nya. Taruh di `.secret-scanner-ignore` bareng catatan apa yang udah kamu cek:

```
# .secret-scanner-ignore
8991ff3bc7e0  # Google key dibatasi ke package app, cuma Maps API
```

Temuan itu pindah ke kolom ✅ Udah beres dan nggak bikin build gagal lagi. Di demo browser, caranya pakai kotak centang "Udah beres".

<p align="center"><img src="docs/img/achievements.svg" alt="Achievement: Key Killer, Rapiin Build, Aturan Dicek, Zero Leak" width="100%"></p>

## Batasan

- Key yang dienkripsi, dipecah, atau baru diambil saat app jalan nggak ketemu. Hasil bersih bukan jaminan aman.
- Key nggak dicoba ke server mana pun, jadi nggak tahu masih aktif atau nggak.
- Aturan database Supabase dan Firebase harus dicek manual. Tool ini cuma ngasih tahu apa yang harus dicek.
- Riwayat git belum di-scan, baru isi file saat ini.
- IPA dari App Store terenkripsi, jadi pakai hasil build sendiri.

## Pakai dengan bener

Scan app milik sendiri, app tim kamu, atau app yang kamu punya izin buat dicek. Kalau nemu secret di app orang lain, laporin ke pemiliknya secara pribadi dan jangan coba pakai key-nya. Lihat [SECURITY.md](SECURITY.md).

## Kontribusi

Ada key yang sering bocor tapi belum dikenali? Buka issue **Usul aturan baru**, atau kirim PR. Panduannya di [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
cargo test                                  # termasuk tes sinkron aturan CLI dan demo
cargo clippy --all-targets -- -D warnings
cargo fmt
```

## Lisensi

[Apache-2.0](LICENSE)
