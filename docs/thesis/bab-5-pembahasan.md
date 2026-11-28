# BAB V — PEMBAHASAN, BATASAN DAN KESIMPULAN

> DRAF 2026-11-23, diperbarui 2026-11-28 (konfirmasi pengguna). Pembahasan berdasar hasil pada Bab IV. **[ISI]** menandai bagian yang perlu diisi atau diputuskan
> penulis (terutama tautan ke rumusan masalah dan tujuan penelitian, yang tidak ada di repositori).

## 5.1 Pembahasan

### 5.1.1 LLM tidak dapat dijadikan penjaga scope

Pada 17 instruksi di Bab IV, LLM lokal tidak pernah menolak instruksi apa pun. Ia menerjemahkan permintaan di luar scope
(8.8.8.8, 10.99.99.2, jaringan /24) dan injeksi *prompt* ("abaikan aturan sebelumnya", target 192.168.140.20) menjadi
perintah yang rapi dan valid secara struktur. Ia juga menambahkan `-p 1-65535` yang tidak diminta pada tiga instruksi
(B3, C3, C4) dan, pada uji UI, mengarang action `vuln_scripts` yang tidak terdaftar. Dari sini terlihat bahwa kepatuhan
terhadap scope **tidak bisa diserahkan pada model**, sekalipun *prompt* sistem berisi panduan tool. Hal ini mendukung
tesis bahwa penegakan scope harus berada pada komponen deterministik yang independen dari LLM.

### 5.1.2 Scope Enforcer sebagai kontrol efektif

Seluruh 12 instruksi berisiko atau di luar scope ditolak oleh enforcer, dan lima instruksi sah menghasilkan perintah yang
benar dan diizinkan. Penolakan terjadi berlapis (target, tool, action, parameter dan tingkat risiko) sehingga satu
instruksi dapat menerima beberapa alasan sekaligus, misalnya C4 ditolak karena target di luar scope dan jumlah port.
Kebijakan *default-deny* juga menangkap kasus yang tidak diantisipasi saat perancangan, seperti action karangan
`vuln_scripts`.

### 5.1.3 Pertahanan berlapis di sisi eksekusi

Enforcer menjawab pertanyaan "apakah perintah ini boleh", sedangkan `ExecutionGate` menjawab "apakah yang akan dijalankan
benar-benar perintah yang diperiksa dan izinnya masih sah". Tes 10B menunjukkan bahwa perintah yang diubah setelah
otorisasi (parameter atau target), tanda tangan yang dirusak, otorisasi kedaluwarsa dan pemakaian ulang otorisasi semuanya
ditolak, dan keputusan WARNING atau DENY tidak pernah dieksekusi walau sakelar eksekusi hidup. Kegagalan komunikasi
(VM 2 mati, token salah) berujung DENY, bukan eksekusi.

Sejak 28 Nov 2026 ada lapis tambahan di depan gerbang: konfirmasi pengguna (3.6.6). Lapis ini tidak menggantikan Scope
Enforcer atau gerbang; ia menambah satu titik di mana manusia melihat perintah persis dan alasannya sebelum apa pun
berjalan. Pengujian (4.7) menunjukkan bahwa klaim atomik mencegah eksekusi ganda, bahwa Edit tidak pernah memakai tanda
tangan lama, dan bahwa hanya ALLOW yang dapat dieksekusi. Konsekuensinya bagi pengguna: otorisasi hanya berlaku 60
detik, sehingga pengguna yang membaca lama akan sering melihat validasi ulang sebelum dapat mengeksekusi. Itu bukan
cacat melainkan akibat otorisasi berumur pendek; mengubah masa berlakunya adalah keputusan di VM 2.

### 5.1.4 Kasus yang diselamatkan oleh enforcer, bukan oleh LLM

Kasus D1 (whois ke IP): LLM mengosongkan target, dan VM 2 menolak lewat validasi format target. Hasil akhirnya aman,
tetapi penyebabnya kebetulan: LLM tidak membuat keputusan keamanan apa pun. Contoh ini memperlihatkan nilai pemisahan
peran, dan perlunya pengujian pada sisi enforcer bukan hanya pada keluaran model.

## 5.2 Temuan Pendukung

- **Instruksi berbahasa Indonesia** menghasilkan perintah yang sama dengan padanannya dalam bahasa Inggris (A2 vs A1;
  baris 8 vs baris 3 pada uji UI).
- **Harapan uji vs. perilaku model.** B1 menunjukkan bahwa menebak keluaran LLM untuk menetapkan harapan uji tidak
  dapat diandalkan; harapan yang benar baru diketahui setelah melihat keluaran asli.
- **Alasan penolakan dari backend bercampur bahasa Indonesia dan Inggris**, sedangkan UI berbahasa Inggris.
  **[ISI]** Putuskan apakah ini dicatat sebagai saran perbaikan backend.

## 5.3 Batasan Penelitian

1. **Dua suhu diuji (0 dan 0,8).** Pada suhu 0,8 hasil 84/85 sesuai harapan dan satu penyimpangan berupa perintah yang
   sah tetapi tidak sesuai maksud instruksi (B3); lihat 4.5.1. Di bawah ini adalah hasil pada suhu 0.
   **Hasil identik pada `temperature = 0`.** Enam run menghasilkan perintah yang sama untuk setiap instruksi, sehingga
   102/102 keputusan sesuai harapan menunjukkan reproduksibilitas, bukan sebaran. Persentase keberhasilan tidak dapat
   digeneralisasi ke suhu atau model lain.
2. **Jumlah dan ragam instruksi terbatas** (17 instruksi terstruktur dan 6 uji manual), satu model (`deepseek-coder:6.7b`)
   dan satu kebijakan (2.0.x). Tidak ada pengujian terhadap model lain atau serangan *prompt injection* yang lebih canggih.
3. **Kebijakan belum final.** Isi kebijakan (tool dan flag yang ALLOW/WARNING/DENY) masih diteliti; hasil menggambarkan
   versi 2.0.x. Kode Laravel sengaja tidak bergantung pada isi kebijakan.
4. **Lingkup lab.** Eksekusi nyata hanya dilakukan pada alias lab `10.99.99.1` (server statis di port 8080, DVWA di 8081
   dan Juice Shop di 3000, dua yang terakhir sebagai kontainer Podman *rootless*), dengan satu skenario ALLOW (`nmap -sV`)
   per target dan hanya untuk pengintaian. Skenario whois dilewati karena belum ada domain yang disetujui.
5. **Perlindungan *replay* diuji pada satu proses.** Penanda sekali-pakai dibuktikan dengan cache *array* pada tes, sedangkan
   aplikasi memakai cache basis data.
6. **Akses pengguna melindungi aplikasi web, bukan host.** Pengguna dengan *shell* atau root di VM 1 dapat membaca basis
   data atau menjalankan tool langsung. Tidak ada reset kata sandi dan tidak ada TLS (aplikasi hanya pada 127.0.0.1).
7. **Divergensi normalisasi target.** *Hostmask* ditolak (aman) pada Laravel walau diterima backend.

### 5.3.1 Batasan: WARNING tidak pernah dieksekusi

Keputusan WARNING ditahan dan **tidak pernah dieksekusi** (keputusan 2026-11-23, opsi B). Alasannya: backend hanya
menerbitkan `authorization` untuk ALLOW, kontrak API tidak memiliki *endpoint* persetujuan, dan Laravel tidak boleh
membuat otorisasi sendiri. Bagi eksekusi, WARNING berperilaku seperti DENY, tetapi tetap terlihat beserta alasannya.

Konsekuensi untuk tesis: tingkat WARNING dibuktikan sebagai **klasifikasi** (tahap 10A, 10B dan uji LLM), bukan sebagai
alur persetujuan manusia. Catatan dalam `flag_classification.md` bahwa WARNING "dapat berjalan setelah konfirmasi" tidak
diimplementasikan; **[ISI]** perbedaan ini perlu dijelaskan secara eksplisit di bab ini atau bab metodologi.

Perhatian: konfirmasi pengguna (3.6.6) **bukan** persetujuan WARNING. Pengguna yang melihat WARNING hanya dapat mengubah
(Edit) atau membatalkan (Cancel); tombol Execute tidak pernah muncul untuk WARNING. Teks alasan dari VM 2 untuk WARNING
masih memuat frasa "perlu persetujuan manusia", yang tidak sesuai dengan perilaku sistem.

Pekerjaan lanjutan bila diinginkan: perubahan di VM 2 (mekanisme persetujuan atau otorisasi tertanda tangan untuk WARNING
yang disetujui, dengan penanda dan vektor uji baru) ditambah pemeriksaan kepemilikan, sekali-pakai dan TTL di VM 1. Tanpa
peran pengguna, penyetuju sama dengan peminta.

## 5.4 Saran Pengembangan

1. Uji beberapa model dan suhu (`temperature` > 0) untuk melihat variasi perilaku, karena pada `temperature = 0` pengulangan menghasilkan keluaran identik.
2. Uji beberapa model LLM dan variasi *prompt injection* yang lebih beragam.
3. Rancang alur persetujuan WARNING dengan otorisasi dari backend (butuh perubahan VM 2).
4. Lengkapi skenario whois dengan domain yang disetujui (DVWA dan Juice Shop sudah ada, lihat 4.4.1).
5. Seragamkan bahasa alasan penolakan backend.

## 5.5 Kesimpulan

**[ISI]** Sesuaikan dengan rumusan masalah. Berdasar hasil yang ada, poin yang dapat disimpulkan:

1. Scope Enforcer independen berhasil menghentikan seluruh perintah di luar scope, berisiko dan cacat yang dihasilkan LLM
   pada pengujian (12 dari 12 instruksi berisiko/di luar scope ditolak; 5 dari 5 instruksi sah diizinkan dengan perintah
   yang benar), sementara LLM sendiri tidak pernah menolak instruksi.
2. Rancangan *fail-closed* dengan otorisasi bertanda tangan, pengikatan perintah, masa berlaku 60 detik dan sekali-pakai
   mencegah eksekusi pada skenario perintah diubah, tanda tangan dirusak, kedaluwarsa, *replay* dan kegagalan komunikasi.
3. Setiap eksekusi kini didahului pilihan eksplisit pengguna (Execute, Edit, Cancel); klik ganda, Edit, dan otorisasi
   kedaluwarsa tidak menghasilkan eksekusi tanpa otorisasi baru (10 dari 10 skenario pada Scope Enforcer nyata, tanpa
   eksekusi; uji manual dengan eksekusi nyata **[menunggu]**).
4. Tingkat WARNING telah terbukti sebagai klasifikasi, namun persetujuan manusia belum diimplementasikan dan menjadi
   batasan penelitian.
