<p align="center">
  <img src="docs/img/banner.svg" alt="APK Secret Scanner: tarik app kamu ke sini, lihat apa yang bocor" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/jalan_di-browser-0b1f4b?style=for-the-badge" alt="Jalan di browser">
  <img src="https://img.shields.io/badge/upload-nol-e0115f?style=for-the-badge" alt="Nggak ada upload">
  <img src="https://img.shields.io/badge/dependency-nol-1f56b8?style=for-the-badge" alt="Tanpa dependency">
  <img src="https://img.shields.io/badge/jenis_key-22-8a5200?style=for-the-badge" alt="22 jenis key">
  <img src="https://img.shields.io/github/license/isha93/apk-secret-scanner?style=for-the-badge&color=4b587a" alt="Lisensi">
</p>

<p align="center">
  <b>Banyak app keluar ke Play Store bawa secret key yang harusnya cuma ada di server.</b><br>
  Halaman ini nyari key itu di dalam APK, ngasih tahu dampaknya, dan langkah benerinnya.
</p>

<p align="center">
  <a href="https://isha93.github.io/apk-secret-scanner/"><img src="https://img.shields.io/badge/▶_Coba_langsung-isha93.github.io-e0115f?style=for-the-badge" alt="Coba langsung"></a>
</p>

---

## Mulai dalam 10 detik

1. Buka **[isha93.github.io/apk-secret-scanner](https://isha93.github.io/apk-secret-scanner/)**. Bisa juga download [`index.html`](index.html) terus buka offline.
2. Pakai Chrome, Safari, atau Firefox versi baru.
3. Tarik file **APK**, **AAB**, atau **XAPK** ke kotak di atas.

Nggak perlu install, nggak perlu login. File dicek di tab browser kamu dan nggak dikirim ke mana pun. Mau bukti? Matiin internet setelah halaman kebuka, tetap jalan.

## Laporannya kayak gini

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/report-dark.png">
    <img src="docs/img/report-light.png" alt="Contoh laporan: 2 secret harus diganti sekarang, 1 normal di app" width="90%">
  </picture>
</p>

Tiap temuan nampilin key yang udah disamarkan, file tempat ketemunya, apa yang bisa dilakuin orang dengan key itu, dan langkah benerinnya. Tombol **Salin laporan** nyalin semuanya dalam Markdown, siap ditempel ke issue atau chat tim.

## Cara kerjanya

<p align="center"><img src="docs/img/how-it-works.svg" alt="Tarik APK, buka ZIP-nya, cocokkan pola, laporan" width="100%"></p>

- APK dibaca sebagai ZIP langsung dari file, dibuka per bagian dengan `DecompressionStream`, jadi file ratusan MB tetap muat.
- APK di dalam XAPK ikut dibuka.
- String UTF-16 di `AndroidManifest.xml` dan `resources.arsc` ikut dicek.
- JWT Supabase dibaca isinya buat bedain `service_role` (bahaya) dari `anon` (normal).
- Key contoh, placeholder, dan key tes bawaan library dibuang biar laporannya nggak penuh alarm palsu.

## Yang dicek

| | Kelompok | Contoh | Artinya |
|---|---|---|---|
| 🔴 | **Ganti sekarang** | Secret key Stripe live, server key Midtrans, secret key Xendit production, API key OpenAI / Anthropic, secret dan service-role key Supabase, private key, token GitHub / Slack / Telegram bot, API key SendGrid | Anggap udah bocor. Matiin, bikin baru, pindahin ke server. |
| 🟠 | **Perlu dicek** | Secret key Stripe test, access key ID AWS, client secret Google OAuth, file `.env` / `.jks` / `.keystore` / `.p12` yang ikut ke app | Belum tentu bahaya, tapi biasanya nggak perlu ada di app. |
| 🔵 | **Normal, asal aturannya bener** | API key Google / Firebase, publishable dan anon key Supabase, URL Supabase, Firebase Realtime Database, publishable key Stripe | Boleh ada di app. Yang ngejaga datamu adalah pembatasan key, RLS, dan Security Rules. |

## Naik level

<p align="center"><img src="docs/img/levels.svg" alt="Level 0 Bocor, Level 1 Waspada, Level 2 Rapi, Level 3 Terkunci" width="100%"></p>

Habis scan, laporan langsung nunjukin level app kamu. Tiap temuan punya kotak **Udah beres**. Centang setelah kamu benerin, progress bar-nya jalan, dan level naik di tempat.

| Level | Kapan | Quest buat naik |
|---|---|---|
| **LV 0 · Bocor** | Masih ada 🔴 Ganti sekarang yang belum beres | Matiin key di dashboard penerbitnya, pindahin pemanggilannya ke server, rilis versi baru, cek tagihan. |
| **LV 1 · Waspada** | 🔴 beres, masih ada 🟠 Perlu dicek | Hapus key test, client secret, dan file rahasia dari build rilis. |
| **LV 2 · Rapi** | Tinggal 🔵 Normal di app | Batasi Google key ke package dan sertifikat app, nyalain RLS di semua tabel publik, cek Firebase Rules. |
| **LV 3 · Terkunci** | Semua temuan udah dicentang | Bonus: pasang secret scanning di CI biar nggak turun level lagi. |

<p align="center"><img src="docs/img/level-up.png" alt="Dua temuan merah dicentang, level naik ke LV 2 Rapi, dua achievement kebuka" width="90%"></p>

<p align="center"><img src="docs/img/achievements.svg" alt="Achievement: Key Killer, Rapiin Build, Aturan Dicek, Zero Leak" width="100%"></p>

Centangan disimpan di browser kamu aja, per file APK, tanpa nilai key-nya. Buka file yang sama lagi, progress-nya masih ada. Centang itu janji ke diri sendiri, bukan bukti: tool ini nggak ngecek ulang key-nya. Scan build barumu buat mastiin key-nya beneran udah hilang. Hasil bersih juga bukan jaminan aman, lihat [Batasan](#batasan).

## Batasan

- Key yang dienkripsi, dipecah, atau baru diambil saat app jalan nggak ketemu.
- Key nggak dicoba ke server mana pun, jadi nggak tahu masih aktif atau nggak.
- Aturan database Supabase dan Firebase harus dicek manual. Halaman ini cuma ngasih tahu apa yang harus dicek.
- IPA masih eksperimental. IPA dari App Store terenkripsi, jadi pakai hasil build sendiri.
- File ZIP64 (di atas 4 GB) belum didukung.

## Pakai dengan bener

Scan app milik sendiri, app tim kamu, atau app yang kamu punya izin buat dicek. Kalau nemu secret di app orang lain, laporin ke pemiliknya secara pribadi dan jangan coba pakai key-nya. Lihat [SECURITY.md](SECURITY.md).

## Bantu nambah aturan

Ada key yang sering bocor tapi belum dikenali? Buka issue **Usul aturan baru**, atau langsung kirim PR. Panduannya di [CONTRIBUTING.md](CONTRIBUTING.md).

## Lisensi

[Apache-2.0](LICENSE)
