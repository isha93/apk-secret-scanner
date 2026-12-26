# apk-secret-scanner

Tarik file APK ke halaman, lalu lihat API key dan secret yang ikut ke dalam app, dampaknya, dan cara benerinnya.

Semua dicek di browser. File nggak di-upload ke mana pun, dan halaman tetap jalan walau internet dimatiin setelah kebuka.

## Cara pakai

Buka `index.html` di browser (Chrome, Safari, atau Firefox versi baru), lalu tarik file APK, AAB, atau XAPK ke kotak di atas.

Hasilnya dibagi tiga:

- **Ganti sekarang**: secret yang nggak boleh ada di app, misalnya secret key Stripe live, server key Midtrans, secret key Xendit, API key OpenAI/Anthropic, service-role key Supabase, private key, token GitHub/Slack/Telegram, API key SendGrid.
- **Perlu dicek**: key test, access key ID AWS, client secret Google OAuth, file `.env` / keystore yang ikut ke app.
- **Normal, asal aturannya bener**: API key Google/Firebase, publishable/anon key Supabase, URL Supabase dan Firebase Realtime Database, publishable key Stripe.

Nilai key disamarkan di laporan. Tombol "Salin laporan" menyalin hasilnya dalam Markdown.

## Batasan

- Key yang dienkripsi, dipecah, atau baru diambil saat app jalan nggak ketemu. Hasil bersih bukan berarti app pasti aman.
- Key nggak dicoba ke server mana pun, jadi nggak tahu masih aktif atau nggak.
- Aturan database Supabase dan Firebase harus dicek manual.
- IPA masih eksperimental. IPA dari App Store terenkripsi, jadi pakai hasil build sendiri.

Pakai hanya untuk app milik sendiri atau yang kamu punya izin untuk dicek.

## Lisensi

Apache-2.0
