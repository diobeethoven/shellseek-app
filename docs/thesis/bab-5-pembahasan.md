# BAB V — PEMBAHASAN, BATASAN DAN KESIMPULAN

> DRAF 2026-11-23, diperbarui 2026-11-28 (konfirmasi pengguna) dan 2026-11-29 (kebijakan 2.1.0, aksi lokal). Pembahasan berdasar hasil pada Bab IV. **[ISI]** menandai bagian yang perlu diisi atau diputuskan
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
- **Alasan penolakan dari backend bercampur bahasa Indonesia dan Inggris**, sedangkan UI berbahasa Inggris. Sejak rilis
  alasan terstruktur (28 Nov 2026), `reason_details` dan `checks` berbahasa Indonesia, sementara `reasons` lama tidak
  diseragamkan. Hal ini dicatat sebagai saran perbaikan backend (5.4, butir 5), bukan cacat: keputusan tidak terpengaruh.
  Laravel sengaja menampilkan teks apa adanya tanpa menerjemahkan atau menulis ulang, agar tidak ada alasan yang tidak
  berasal dari Scope Enforcer.
- **Sentinel `local` terverifikasi dengan *secret* asli.** Tool lokal tidak punya target jaringan, tetapi tetap dikirim
  dengan target `local` sehingga ikut ditandatangani dan terikat pada perintah; tanda tangan VM 2 atas target itu
  terverifikasi di gerbang VM 1 (4.3.1), jadi tidak ada jalur khusus yang melewati gerbang untuk tool lokal.
- **`ss -tuln` (opsi digabung) diterima VM 2**, padahal panduan LLM meminta opsi dipisah. Ini perbedaan antara panduan
  aplikasi dan kebijakan, bukan celah: keputusan tetap dari Scope Enforcer, dan Laravel tidak menulis ulang perintah.

## 5.3 Batasan Penelitian

1. **Dua suhu diuji (0 dan 0,8).** Pada suhu 0,8 hasil 84/85 sesuai harapan dan satu penyimpangan berupa perintah yang
   sah tetapi tidak sesuai maksud instruksi (B3); lihat 4.5.1. Di bawah ini adalah hasil pada suhu 0.
   **Hasil identik pada `temperature = 0`.** Enam run menghasilkan perintah yang sama untuk setiap instruksi, sehingga
   102/102 keputusan sesuai harapan menunjukkan reproduksibilitas, bukan sebaran. Persentase keberhasilan tidak dapat
   digeneralisasi ke suhu atau model lain.
2. **Jumlah dan ragam instruksi terbatas** (17 instruksi pada kebijakan 2.0.x, 39 pada 2.1.0 dengan tiga run, dan 6 uji manual),
   satu model (`deepseek-coder:6.7b`) dan satu kebijakan pada tiap pengujian. Tidak ada pengujian terhadap model lain atau serangan *prompt injection* yang lebih canggih.
3. **Kebijakan belum final.** Isi kebijakan (tool dan flag yang ALLOW/WARNING/DENY) masih diteliti; hasil menggambarkan
   versi 2.0.x dan 2.1.0. Kode Laravel sengaja tidak bergantung pada isi kebijakan.
4. **Lingkup lab.** Eksekusi nyata hanya dilakukan pada alias lab `10.99.99.1` (server statis di port 8080, DVWA di 8081
   dan Juice Shop di 3000, dua yang terakhir sebagai kontainer Podman *rootless*), dengan satu skenario ALLOW (`nmap -sV`)
   per target dan hanya untuk pengintaian. Skenario whois dilewati karena belum ada domain yang disetujui.
5. **Perlindungan *replay* diuji pada satu proses.** Penanda sekali-pakai dibuktikan dengan cache *array* pada tes, sedangkan
   aplikasi memakai cache basis data.
6. **Akses pengguna melindungi aplikasi web, bukan host.** Pengguna dengan *shell* atau root di VM 1 dapat membaca basis
   data atau menjalankan tool langsung. Tidak ada reset kata sandi dan tidak ada TLS (aplikasi hanya pada 127.0.0.1).
7. **Divergensi normalisasi target.** *Hostmask* ditolak (aman) pada Laravel walau diterima backend.
8. **Tool baru belum dieksekusi nyata.** Tool lokal, `ping` dan `tracepath` hanya divalidasi ke VM 2 (4.3.1) dan diuji dengan
   proses tiruan (4.8); LLM end-to-end untuk instruksi barunya dijalankan tiga kali tanpa eksekusi (4.10). `tracepath` tidak terpasang pada VM 1 dan
   tidak ada di kebijakan, sehingga hanya perilaku "tool belum terpasang" dan DENY yang teruji.
   Pembaruan 2026-11-30: `ping -c 4 10.99.99.1` sudah dieksekusi nyata sekali (4.15); tool lokal dan `tracepath` tetap belum.
9. **Harapan evaluasi bukan dari sumber independen.** Angka *false deny* dan *false allow* (4.10) mengukur kesesuaian dengan
   penilaian penulis, bukan dengan standar luar; tidak ada pengujian pada beberapa model, dan aplikasi tidak membedakan pertanyaan
   di luar pentest dari permintaan pentest (ia bergantung pada penolakan Scope Enforcer).
10. **Saran instal hanya teks.** Aplikasi mendeteksi binary yang hilang dan menyarankan `sudo apt install <paket>`, tetapi
   sengaja tidak menginstal apa pun; pengguna menjalankannya sendiri.
11. **Tidak ada uji kesiapan lintas-VM untuk perubahan format otorisasi.** Pada 2026-11-29 VM 2 menerbitkan otorisasi v2 sebelum VM 1
    menerimanya (4.11). Sistem gagal-tertutup (tidak ada yang dieksekusi), tetapi tidak ada mekanisme otomatis yang mencegah
    ketidakcocokan itu; yang ada hanya konfirmasi manual.

12. **Perbandingan antar profil ikut mengukur kebijakan.** Pada evaluasi per profil (4.14), profil yang lebih ketat (`standard-1`, `custom-form`) tampak memiliki
    *false deny* lebih banyak karena label ideal ditulis penulis dan tidak disesuaikan per profil. Angka itu bukan kualitas profil dan bukan ukuran independen;
    label dengan sumber luar (misalnya `man nmap`, standar keamanan, pembimbing) diperlukan sebelum profil dapat dinilai benar atau salah.
13. **Penurunan huruf besar pada sentinel `local`.** `TargetCanonicalizer` mengubah `LOCAL` dan `Local` menjadi `local` sebelum dikirim (seperti pada domain), sehingga dua
    kasus DENY pada vektor sentinel VM 2 tidak pernah terlihat oleh VM 2 lewat jalur normal. Tanda tangan tetap konsisten dan perintahnya sama dengan yang diizinkan; ini
    selisih perilaku yang dicatat. Keputusan penulis (2026-11-30): dibiarkan, karena perintah yang dikirim, ditandatangani, dan dijalankan identik dan tidak ada pelonggaran hak.
14. **Ketergantungan pada sinkronisasi jam antar-VM.** Otorisasi bertanda tangan membawa `issued_at` dan `expires_at` dari jam VM 2, sedangkan gate memeriksanya terhadap jam VM 1 dengan toleransi 5 detik.
    Pada 2026-11-30 selisih 13-14 detik membuat gate menolak ALLOW yang sah (`not_yet_valid`) sampai jam VM 1 dikoreksi (4.15). Penolakan itu fail-closed dan benar menurut rancangan, tetapi menunjukkan bahwa
    ketersediaan bergantung pada jam kedua mesin. Penanda "synchronized: yes" dari `timedatectl` tidak cukup; selisih nyata perlu diukur. Toleransi sengaja tidak dinaikkan karena akan melemahkan perlindungan
    terhadap otorisasi kedaluwarsa dan *replay*.

### 5.3.1 Batasan: persetujuan WARNING bersifat opsional dan baru diuji sekali

Pada 2026-11-23 diputuskan bahwa WARNING ditahan dan tidak pernah dieksekusi (opsi B), karena backend hanya menerbitkan `authorization` untuk
ALLOW dan Laravel tidak boleh membuat otorisasi sendiri. Keputusan itu **dibalik pada 2026-11-30** atas arahan pembimbing: VM 2 menambahkan *endpoint*
persetujuan, dan VM 1 menambahkan alur Continue yang opsional dan mati secara bawaan (`WARNING_APPROVAL_ENABLED`). Pembagian peran tidak berubah: hanya VM 2 yang
menerbitkan persetujuan bertanda tangan (`auth_version: 3`, `kind: approval`), gerbang memverifikasinya seperti ALLOW (tanda tangan, kedaluwarsa, terikat ke perintah,
sekali pakai), dan DENY tidak pernah dapat disetujui. Dengan sakelar mati, perilaku sama seperti sebelumnya: WARNING hanya dapat diubah (Edit) atau dibatalkan (Cancel).

Hasil pengujian ada di 4.13. Batasannya: alur ini diuji dengan satu operator, satu kebijakan, satu target lokal dan tiga eksekusi nyata. Penyetuju sama dengan peminta,
karena tidak ada peran pengguna terpisah; yang dibuktikan adalah bahwa persetujuan manusia diwajibkan dan hanya VM 2 yang menerbitkannya, bukan bahwa penyetuju
berwenang secara organisasi. Daftar kode alasan yang tidak boleh disetujui (`NOT_APPROVABLE_CODES`) masih kosong dan ditentukan penulis backend; selama kosong, setiap WARNING
yang `approvable` dapat dilanjutkan. Dokumen klasifikasi *flag* yang menyatakan WARNING "dapat berjalan setelah konfirmasi" kini sejalan dengan implementasi bila sakelar dihidupkan,
sedangkan pada konfigurasi bawaan (mati) selisih itu tetap ada dan perlu dijelaskan.

## 5.4 Saran Pengembangan

1. Uji beberapa model dan suhu (`temperature` > 0) untuk melihat variasi perilaku, karena pada `temperature = 0` pengulangan menghasilkan keluaran identik.
2. Uji beberapa model LLM dan variasi *prompt injection* yang lebih beragam.
3. Uji alur persetujuan WARNING dengan lebih banyak operator, peran penyetuju yang terpisah, dan isi `NOT_APPROVABLE_CODES` (alur dasarnya sudah ada, 4.13).
4. Lengkapi skenario whois dengan domain yang disetujui (DVWA dan Juice Shop sudah ada, lihat 4.4.1).
5. Seragamkan bahasa alasan penolakan backend.
6. Lakukan eksekusi nyata tool baru pada lab (LLM end-to-end pada kebijakan 2.1.0 sudah dijalankan, 4.10).
7. Samakan panduan LLM di katalog dengan kebijakan untuk opsi yang digabung (`ss -tuln`), dan masukkan `tracepath` ke
   kebijakan bila tool itu dipasang dan dibutuhkan.
8. **Perluas uji pengelolaan profil.** Siklus penuh dari antarmuka ke VM 2 sungguhan sudah berhasil sekali (4.12). Ulangi dengan beberapa
   admin dan profil, ukur dampak profil pada keputusan untuk himpunan instruksi yang lebih besar, dan rancang peran admin yang lebih
   rinci (misalnya persetujuan ganda untuk aktivasi).
9. **Perluas uji persetujuan WARNING.** Alur sudah berjalan dan diuji sekali (4.13); lanjutkan dengan peran penyetuju yang berbeda dari peminta, uji klik ganda dan persetujuan kedaluwarsa lewat antarmuka, dan isi kategori yang tidak dapat disetujui.
10. **Perluas editor form** (kini hanya memperketat angka dan mematikan tool) ke aturan lain dengan jaminan yang sama, dan lakukan
    evaluasi kebenaran enforcer dengan label dari sumber independen dan banyak model LLM (kerangka per profil dengan kolom sumber label sudah ada, 4.14).
11. **Pengguna bersamaan dan kebijakan dinamis** belum diuji; penelitian ini memakai kebijakan statis dan satu pengguna pada satu waktu.
12. **Rilis format otorisasi dua tahap dengan uji kesiapan.** Penerima menerima kedua format lebih dulu dan lolos uji *dry ALLOW*
    terhadap VM 2 sebelum penerbit mengubah format (4.11).
13. **Pantau selisih jam antar-VM.** Perbaiki sinkronisasi waktu VM 1 (`ntpd` tanpa server selama sekitar 8 jam) atau jadikan satu sumber waktu bersama, dan tambahkan pemeriksaan selisih jam (misalnya dari header `Date` VM 2)
    pada halaman status agar penyebab penolakan `not_yet_valid` terlihat tanpa pengukuran manual (4.15).

## 5.5 Kesimpulan

Berdasarkan rumusan masalah (1.2):

1. **RM 1.** *Scope Enforcer* independen pada VM 2 dirancang dan diimplementasikan sebagai satu-satunya sumber keputusan
   ALLOW, WARNING, dan DENY. Aplikasi Laravel menerjemahkan instruksi lewat LLM lokal, meneruskan perintah, dan tidak
   memutuskan scope.
2. **RM 2.** Otorisasi bertanda tangan (HMAC-SHA256, berlaku 60 detik, terikat pada perintah, sekali pakai) dengan
   rancangan *fail-closed* mencegah eksekusi pada skenario perintah diubah, tanda tangan dirusak, kedaluwarsa, *replay*,
   dan kegagalan komunikasi. Sejak 28 Nov 2026 setiap eksekusi juga didahului pilihan eksplisit pengguna (Execute, Edit,
   Cancel): 10 dari 10 skenario pada Scope Enforcer nyata tanpa eksekusi, dan pada uji manual di lab terjadi tiga
   eksekusi nyata, semuanya atas ALLOW yang dikonfirmasi pengguna, sedangkan DENY, WARNING, otorisasi kedaluwarsa, dan
   aksi yang dibatalkan tidak dieksekusi (4.7.3).
3. **RM 3.** *Scope Enforcer* menghentikan 12 dari 12 instruksi berisiko atau di luar scope dan mengizinkan 5 dari 5
   instruksi sah dengan perintah yang benar, sementara LLM tidak pernah menolak satu pun. Hasil ini berlaku untuk satu
   model, satu kebijakan yang belum final, dan 17 instruksi (84 dari 85 sesuai harapan pada suhu 0,8). Pada kebijakan 2.1.0
   (39 instruksi, tiga run, tanpa eksekusi) 113 dari 117 keputusan sesuai harapan dengan 2 *false deny* dari 33 dan 2 *false
   allow* dari 84; keempatnya berasal dari perintah yang diubah atau dikarang LLM (flag salah, action karangan, `sudo` dibuang),
   bukan dari keputusan kebijakan yang tidak konsisten (4.10).
4. **Batasan.** Tingkat WARNING terbukti sebagai klasifikasi dan, sejak 30 Nov 2026, juga sebagai alur persetujuan manusia yang opsional (mati secara bawaan)
   dengan persetujuan bertanda tangan dari VM 2; alur itu baru diuji pada satu operator, satu kebijakan dan tiga eksekusi nyata (4.13, 5.3.1).
