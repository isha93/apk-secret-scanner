# Kontribusi

Makasih udah mau bantu. Semua logika ada di satu file, `index.html`, tanpa build step.

## Nambah aturan deteksi

Aturan ada di array `R` di dalam `<script>`. Satu aturan bentuknya:

```js
{id:'contoh', s:0, n:'Nama yang dibaca manusia', re:/pola_[A-Za-z0-9]{32}/g,
 d:'Apa yang bisa dilakuin orang kalau punya key ini.',
 f:['Langkah benerin 1.', 'Langkah benerin 2.']}
```

- `s` adalah kelompok: `0` Ganti sekarang, `1` Perlu dicek, `2` Normal di app.
- Untuk secret yang harus di-rotate, pakai `ROT('dashboard Layanan')` di `f` biar langkahnya konsisten.
- Pola harus punya prefix yang khas. Pola yang cuma "32 karakter acak" bakal banyak alarm palsu.
- Tulis `d` dan `f` dalam bahasa sehari-hari, pendek, dan bilang dampaknya, bukan cuma nama key-nya.

## Jangan taruh key asli

Jangan pernah commit key asli, termasuk yang udah dimatiin. Kalau butuh contoh buat ngetes, rakit string-nya dari potongan (lihat bagian "contoh palsu" di akhir script) supaya secret scanner lain nggak salah tangkap.

## Ngetes

1. Buka `index.html` di browser.
2. Tarik APK yang kamu build sendiri dengan key dummy di dalamnya.
3. Pastiin temuan baru muncul di kelompok yang benar, dan key-nya disamarkan.

## Pull request

- Satu PR untuk satu perubahan.
- Ceritain di deskripsi: key apa, kenapa kelompoknya itu, dan gimana kamu ngetesnya.
