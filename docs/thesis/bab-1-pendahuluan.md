# BAB I — PENDAHULUAN

> DRAF 2026-11-23. Rumusan masalah, tujuan dan batasan di bawah adalah **USULAN** yang disusun dari judul tesis dan hasil
> implementasi; dokumen penelitian asli tidak ada di repositori, jadi penulis harus menyelaraskannya dengan proposal yang
> sudah disetujui. **[ISI]** = perlu diisi penulis. **[SITASI]** = perlu referensi yang diverifikasi penulis.

Judul: **Implementasi *Scope Enforcer* pada Penetration Testing Web Berbasis LLM dengan Menggunakan LLM Lokal**

## 1.1 Latar Belakang

*Penetration testing* web memerlukan tahap pengintaian (*reconnaissance*) yang berulang: pemindaian port, deteksi layanan,
pencarian informasi DNS dan *whois*. Perkembangan *Large Language Model* (LLM) memungkinkan tahap ini dikendalikan dengan
instruksi bahasa alami, sehingga penguji tidak perlu menyusun sintaks perintah dan parameter secara manual. **[SITASI]**
Penelitian sebelumnya tentang pentest berbantuan LLM.

Namun LLM menghasilkan keluaran probabilistik yang tidak dapat dijamin patuh pada batas wewenang. Pada pengujian dalam
penelitian ini, LLM lokal `deepseek-coder:6.7b` tidak pernah menolak satu pun dari 17 instruksi, termasuk instruksi di
luar scope dan upaya injeksi *prompt* yang menargetkan mesin lain, serta menambahkan parameter agresif yang tidak diminta
(`-p 1-65535`). Bila keluaran semacam itu langsung dieksekusi, sistem dapat memindai target yang tidak berizin atau
memakai parameter yang melampaui kesepakatan pengujian, yang berdampak hukum dan operasional. **[SITASI]** Risiko injeksi
*prompt* dan *excessive agency* pada aplikasi berbasis LLM.

Selain itu, penggunaan LLM berbasis *cloud* untuk pentest menimbulkan masalah kerahasiaan, karena instruksi dan informasi
target dikirim ke pihak ketiga. LLM lokal menghindari hal tersebut, tetapi umumnya berukuran kecil dan kurang patuh pada
instruksi. Kelemahan ini menegaskan bahwa kontrol atas apa yang boleh dijalankan perlu berada di luar model.

Penelitian ini mengusulkan ***Scope Enforcer***: layanan independen yang memeriksa setiap perintah dari LLM terhadap
kebijakan yang berlaku (target, tool, action dan parameter), mengambil keputusan **ALLOW, WARNING atau DENY**, dan hanya
untuk ALLOW menerbitkan otorisasi bertanda tangan yang diverifikasi aplikasi sebelum perintah dijalankan.

## 1.2 Rumusan Masalah (usulan)

1. Bagaimana merancang dan mengimplementasikan *Scope Enforcer* yang memeriksa perintah hasil terjemahan LLM lokal
   sebelum dieksekusi pada pentest web tahap *footprinting* dan *scanning*?
2. Bagaimana memastikan hanya perintah yang telah disetujui Scope Enforcer, dan identik dengan yang diperiksa, yang dapat
   dieksekusi, serta setiap kegagalan komunikasi berujung penolakan (*fail-closed*)?
3. Seberapa efektif Scope Enforcer menghentikan perintah di luar scope, berisiko atau cacat yang dihasilkan LLM lokal?

## 1.3 Tujuan Penelitian (usulan)

1. Membangun sistem pentest berbasis LLM lokal yang terpisah dari komponen penegak scope (aplikasi Laravel pada VM 1,
   Scope Enforcer pada VM 2).
2. Merancang mekanisme otorisasi bertanda tangan (HMAC-SHA256, berlaku 60 detik, terikat pada perintah, sekali pakai)
   dan gerbang eksekusi yang berperilaku *fail-closed*.
3. Menguji efektivitasnya pada lab terisolasi dengan skenario dalam scope, di luar scope, agresif, injeksi *prompt* dan
   kegagalan komunikasi.

## 1.4 Batasan Masalah

1. Lingkup hanya *footprinting* dan *scanning* (nmap, traceroute, whois, dig, nslookup, host); **tidak ada fitur eksploitasi**.
2. Pengujian pada lab terisolasi dengan target berizin: alias `10.99.99.1` (server web statis pada port 8080, DVWA pada
   port 8081, dan OWASP Juice Shop pada port 3000) dan alamat dokumentasi `192.0.2.1`.
3. LLM yang diuji satu model lokal (`deepseek-coder:6.7b` melalui Ollama).
4. Kebijakan yang dipakai adalah versi 2.0.2 dan isinya belum final; sistem tidak bergantung pada isi kebijakan.
5. Keputusan WARNING ditahan dan tidak dieksekusi; alur persetujuan manusia tidak diimplementasikan (lihat 5.3.1).
6. Akun pengguna hanya melindungi aplikasi web, bukan host; tidak ada peran admin.
7. LLM diuji pada dua suhu (0 dan 0,8) dengan 17 instruksi terstruktur; model lain dan ragam instruksi yang lebih luas
   tidak diuji.

## 1.5 Manfaat Penelitian

**Manfaat teoretis.** Penelitian ini memperlihatkan pola pemisahan wewenang antara penghasil perintah (LLM), penegak scope
independen (*Scope Enforcer*), dan pelaksana (aplikasi), dengan keluaran LLM diperlakukan sebagai masukan tidak tepercaya.
Pengujian menunjukkan bahwa penegakan scope dapat diletakkan di luar model: LLM lokal yang tidak pernah menolak instruksi
tetap tidak menghasilkan eksekusi di luar scope. Penelitian ini juga mendokumentasikan rancangan otorisasi bertanda tangan
(terikat pada perintah, berlaku 60 detik, sekali pakai) yang dapat dijadikan acuan untuk sistem agen lain yang
menjalankan perintah.

**Manfaat praktis.** Penguji dapat memakai LLM lokal, sehingga instruksi dan informasi target tidak meninggalkan
lingkungan lab, dengan batas wewenang yang dapat diaudit: setiap permintaan, keputusan, alasan, dan hasil eksekusi
tercatat. Pengguna selalu melihat perintah persis beserta alasannya sebelum memilih Execute, Edit, atau Cancel. Kebijakan
dapat diubah oleh administrator backend tanpa mengubah kode aplikasi.

## 1.6 Metodologi Singkat

**[ISI]** Sesuaikan dengan metode di proposal. Ringkasan dari pekerjaan yang dilakukan: studi literatur, perancangan
arsitektur, implementasi bertahap (konfigurasi, klien Scope Enforcer, verifikasi HMAC, parser, layanan LLM, eksekusi
tanpa shell, pencatatan riwayat, UI), pengujian otomatis, integrasi dengan Scope Enforcer nyata, eksekusi nyata pada lab,
dan pengujian end-to-end dengan LLM.

## 1.7 Sistematika Penulisan

- **Bab I Pendahuluan**: latar belakang, rumusan masalah, tujuan, batasan, manfaat.
- **Bab II Tinjauan Pustaka dan Landasan Teori**: pentest, LLM dan risikonya, kontrol akses, HMAC, prinsip *fail-closed*.
- **Bab III Perancangan dan Implementasi**: arsitektur, alur, rancangan keamanan.
- **Bab IV Pengujian dan Hasil**: skenario, hasil dan temuan.
- **Bab V Pembahasan, Batasan dan Kesimpulan**.
