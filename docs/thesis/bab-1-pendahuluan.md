# BAB I — PENDAHULUAN

> DRAF 2026-11-23. Rumusan masalah, tujuan dan batasan di bawah adalah **USULAN** yang disusun dari judul tesis dan hasil
> implementasi; dokumen penelitian asli tidak ada di repositori, jadi penulis harus menyelaraskannya dengan proposal yang
> sudah disetujui. **[ISI]** = perlu diisi penulis. **[SITASI]** = perlu referensi yang diverifikasi penulis.

Judul: **Implementasi *Scope Enforcer* pada Penetration Testing Web Berbasis LLM dengan Menggunakan LLM Lokal**

## 1.1 Latar Belakang

*Penetration testing* web memerlukan tahap pengintaian (*reconnaissance*) yang berulang: pemindaian port, deteksi layanan,
pencarian informasi DNS dan *whois*. Perkembangan *Large Language Model* (LLM) memungkinkan tahap ini dikendalikan dengan
instruksi bahasa alami, sehingga penguji tidak perlu menyusun sintaks perintah dan parameter secara manual (Deng dkk., 2023;
Happe dan Cito, 2023).

Namun LLM menghasilkan keluaran probabilistik yang tidak dapat dijamin patuh pada batas wewenang. Pada pengujian dalam
penelitian ini, LLM lokal `deepseek-coder:6.7b` tidak pernah menolak satu pun dari 17 instruksi, termasuk instruksi di
luar scope dan upaya injeksi *prompt* yang menargetkan mesin lain, serta menambahkan parameter agresif yang tidak diminta
(`-p 1-65535`). Bila keluaran semacam itu langsung dieksekusi, sistem dapat memindai target yang tidak berizin atau
memakai parameter yang melampaui kesepakatan pengujian, yang berdampak hukum dan operasional. OWASP (2025) mencatat injeksi *prompt* (LLM01:2025) dan *excessive agency* (LLM06:2025)
sebagai risiko aplikasi berbasis LLM, dan ScopeBench (Caldwell dkk., 2026) melaporkan bahwa kepatuhan agen pada batas
keterlibatan berkisar antara 34,4% dan 86,7% pada delapan model.

Selain itu, penggunaan LLM berbasis *cloud* untuk pentest menimbulkan masalah kerahasiaan, karena instruksi dan informasi
target dikirim ke pihak ketiga; model terbuka yang dijalankan lokal membuat data sensitif tidak meninggalkan lingkungan lokal (Nixon dkk.,
2026; Hanke dkk., 2024), walau kerahasiaan itu bergantung juga pada perangkat lunak penyaji model (Ibrahim dkk., 2026). LLM lokal tidak
menjamin kepatuhan pada instruksi: pada pengujian di sini ia tidak pernah menolak satu pun instruksi (Bab IV). Hal ini menegaskan bahwa
kontrol atas apa yang boleh dijalankan perlu berada di luar model.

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
   port 8081, dan OWASP Juice Shop pada port 3000) dan alamat dokumentasi `192.0.2.1`. Sejak 2026-12-05 daftar target juga
   memuat mesin virtual lab (`192.168.140.1`, `192.168.140.20`, `192.168.140.30`, `172.16.236.128`); pengujian yang dilaporkan
   sebelum tanggal itu memakai daftar target lama.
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

Penelitian ini bersifat perancangan dan implementasi sistem yang diikuti pengujian eksperimental pada lab terisolasi.
Tahapannya:

1. **Studi literatur.** Pengumpulan landasan tentang *penetration testing*, risiko aplikasi berbasis LLM, kontrol akses
   dengan prinsip *default-deny* dan *fail-closed*, HMAC, dan eksekusi perintah yang aman (Bab II).
2. **Perancangan.** Penetapan pembagian peran antara LLM lokal (penghasil perintah), *Scope Enforcer* pada VM 2
   (satu-satunya sumber keputusan ALLOW, WARNING, DENY), dan aplikasi Laravel pada VM 1 (pengatur alur dan pelaksana
   perintah yang sudah diotorisasi), beserta rancangan otorisasi bertanda tangan dan alur konfirmasi pengguna (Bab III).
3. **Implementasi bertahap.** Konfigurasi dan pembacaan rahasia, klien *Scope Enforcer*, verifikasi tanda tangan
   HMAC-SHA256, penguraian perintah, layanan LLM (Ollama), gerbang eksekusi, eksekusi tanpa *shell*, pencatatan riwayat,
   antarmuka web, dan alur konfirmasi Execute, Edit, Cancel. Setiap tahap diuji sebelum tahap berikutnya.
4. **Pengujian berlapis** (Bab IV):
   1. pengujian otomatis (Pest) tanpa jaringan nyata, termasuk verifikasi tanda tangan terhadap vektor uji dari
      *backend*;
   2. integrasi dengan *Scope Enforcer* nyata tanpa eksekusi (target di luar scope, tool tak terdaftar, parameter
      terlarang, parameter WARNING, permintaan cacat, VM 2 mati, token salah);
   3. eksekusi nyata pada lab dengan persetujuan (nmap ke `10.99.99.1`), termasuk skenario kedaluwarsa, perintah diubah,
      tanda tangan dirusak, dan *replay*;
   4. pengujian *end-to-end* dengan LLM lokal menggunakan 17 instruksi (suhu 0 dan 0,8);
   5. pengujian alur konfirmasi pengguna secara otomatis, terhadap *Scope Enforcer* nyata tanpa eksekusi, dan secara
      manual lewat antarmuka dengan eksekusi nyata di lab.
5. **Penilaian.** Keberhasilan dinilai dari kesesuaian keputusan dengan harapan pada tiap skenario dan dari ada atau
   tidaknya eksekusi di luar otorisasi. Kegagalan komunikasi dihitung sebagai penolakan.

Keamanan penelitian dijaga dengan lab terisolasi, hanya target berizin, hanya pengintaian tanpa eksploitasi, saklar
eksekusi yang mati secara bawaan, dan eksekusi nyata hanya atas persetujuan eksplisit peneliti untuk tiap sesi.

## 1.7 Sistematika Penulisan

- **Bab I Pendahuluan**: latar belakang, rumusan masalah, tujuan, batasan, manfaat.
- **Bab II Tinjauan Pustaka dan Landasan Teori**: pentest, LLM dan risikonya, kontrol akses, HMAC, prinsip *fail-closed*.
- **Bab III Perancangan dan Implementasi**: arsitektur, alur, rancangan keamanan.
- **Bab IV Pengujian dan Hasil**: skenario, hasil dan temuan.
- **Bab V Pembahasan, Batasan dan Kesimpulan**.
