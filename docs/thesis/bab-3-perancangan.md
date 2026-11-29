# BAB III — PERANCANGAN DAN IMPLEMENTASI SISTEM

> DRAF 2026-11-23, diperbarui 2026-11-28 (konfirmasi pengguna) dan 2026-11-29 (aksi lokal, kebijakan 2.1.0, tab Scope Enforcer). Disusun dari `docs/architecture.md`, `CLAUDE.md` dan laporan di `docs/integration/`. Penomoran bab,
> sitasi dan gaya bahasa perlu disesuaikan dengan template kampus. Bagian bertanda **[ISI]** perlu diisi penulis.

## 3.1 Gambaran Umum

Sistem yang dibangun bernama ShellSeek. Pengguna mengetik instruksi dalam bahasa alami (misalnya "pindai port 8080
pada 10.99.99.1 dan tentukan versi layanannya"). Sebuah LLM lokal menerjemahkannya menjadi perintah terstruktur.
Keluaran LLM diperlakukan sebagai **tidak tepercaya**: LLM dapat memilih target yang salah, parameter yang terlalu
agresif, atau tool yang tidak diizinkan. Karena itu setiap perintah wajib diperiksa oleh **Scope Enforcer**, layanan
independen yang berjalan di mesin virtual terpisah, sebelum boleh dijalankan.

Lingkup sistem adalah *footprinting* dan *scanning* pada lab terisolasi dengan target yang berizin. Sistem tidak
memiliki fitur eksploitasi.

## 3.2 Pembagian Peran

| Pihak | Boleh | Tidak boleh |
|---|---|---|
| LLM (Ollama, `deepseek-coder:6.7b`) | Menghasilkan perintah terstruktur dari instruksi | Menentukan atau mengubah aturan scope, memberi izin |
| Aplikasi Laravel (VM 1) | Mengatur alur, menampilkan UI, menjalankan perintah yang **sudah diotorisasi**, mencatat riwayat | Memutuskan scope sendiri, menimpa keputusan Scope Enforcer |
| Scope Enforcer (VM 2) | Satu-satunya sumber keputusan ALLOW/WARNING/DENY dan otorisasi bertanda tangan | Menjalankan tool pentest atau LLM |
| Pengguna aplikasi | Menjalankan recon, melihat dan mengelola riwayat **miliknya sendiri** | Memengaruhi atau melewati Scope Enforcer |

Pemisahan ini adalah inti rancangan: pihak yang menghasilkan perintah (LLM) bukan pihak yang memutuskan izin, dan
pihak yang menjalankan perintah (Laravel) bukan pihak yang menerbitkan izin.

## 3.3 Topologi

```
Browser -> VM 1 (Parrot OS, Host-Only 192.168.140.1)
             Laravel 12 (Blade), Ollama 127.0.0.1:11434 (hanya lokal), nmap, whois, dig, ping, traceroute dan perintah dasar Linux
             ScopeEnforcerClient --HTTP/JSON--> VM 2 (Ubuntu Server 24.04, FastAPI 192.168.140.20:8000)
```

Port 8000 di VM 2 hanya menerima koneksi dari 192.168.140.1. Ollama hanya mendengarkan pada *loopback*.

**Catatan versi framework.** Dokumen penelitian awal menyebut Laravel 11. Implementasi memakai **Laravel 12** karena
Laravel 11 tidak lagi menerima perbaikan keamanan (berakhir Maret 2026). Keputusan ini diambil pada 2026-11-18.

## 3.4 Komponen Aplikasi (VM 1)

Arsitektur MVC dengan lapisan layanan (*service layer*), basis data SQLite, tampilan Blade dengan CSS/JS biasa.

| Komponen | Tanggung jawab |
|---|---|
| `ReconPipeline` | Mengatur satu permintaan; mencatat setiap langkah sebelum langkah berikutnya |
| `LlmService` | Memanggil Ollama `/api/chat` dengan skema JSON terstruktur |
| `CommandParsingService` | Memeriksa **struktur** keluaran LLM saja; tidak memperbaiki apa pun |
| `TargetCanonicalizer` | Menormalkan target ke bentuk yang sama dengan backend (tanpa keputusan scope) |
| `ScopeEnforcerClient` | Klien HTTP ke VM 2; setiap kegagalan dianggap DENY |
| `ExecutionGate` | Memverifikasi keputusan, tanda tangan HMAC, masa berlaku dan kecocokan perintah |
| `ExecutionService` | Menjalankan perintah terotorisasi sebagai executable + array argumen, tanpa shell |
| `HistoryLogService` | Mencatat permintaan, keputusan dan hasil; rahasia disamarkan |

## 3.5 Alur Satu Permintaan

1. **Akses.** Permintaan harus melewati autentikasi dan akun aktif.
2. **Pencatatan.** Instruksi dicatat di `activity_logs`.
3. **LLM.** Instruksi diterjemahkan menjadi JSON `{tool, action, target, parameters}`. Bila gagal, tidak ada yang dikirim
   ke VM 2.
4. **Struktur.** `CommandParsingService` hanya menerima objek JSON dengan tepat empat kunci. Tool yang tidak dikenal
   tetap dikirim agar backend yang menolaknya.
5. **Validasi.** `ScopeEnforcerClient` mengirim perintah ke VM 2 tanpa perubahan.
6. **Keputusan dan aksi tertunda.** Jawaban VM 2 disimpan di server sebagai *aksi tertunda* (`pending_actions`).
   Permintaan ini **tidak menjalankan apa pun**. Alasan keputusan selalu ditampilkan.
   - **ALLOW**: pengguna memilih **Execute**, **Edit**, atau **Cancel**. Bila binary tool belum terpasang, Execute tidak
     ditawarkan dan pengguna hanya melihat saran instal sebagai teks (bagian 3.6.7).
   - **WARNING**: ditahan dan tidak dijalankan (lihat 5.3.1); hanya Edit dan Cancel.
   - **DENY** dan gagal-tertutup: tidak dapat dijalankan; hanya Edit (validasi ulang) dan Cancel.
7. **Konfirmasi.** Pengguna selalu memilih lebih dulu (bagian 3.6.6). Tidak ada eksekusi otomatis.
8. **Eksekusi.** Hanya setelah Execute dipilih dan gerbang menyatakan sah. Terdapat sakelar pengaman
   `EXECUTION_ENABLED` yang bawaannya mati.
9. **Hasil.** Semua tahap tercatat di riwayat dan ditampilkan ke pengguna.

## 3.6 Rancangan Keamanan

### 3.6.1 Default-deny dan fail-closed

Segala sesuatu selain "respons 200 + keputusan ALLOW + `execution_allowed` bernilai true + otorisasi yang valid"
diperlakukan sebagai DENY. Ini mencakup VM 2 mati, *timeout*, JSON rusak, status 401/413/500 dan tanda tangan yang tidak
valid. Jika penulisan riwayat gagal, perintah tidak dijalankan.

### 3.6.2 Otorisasi bertanda tangan

Untuk keputusan ALLOW, backend menerbitkan otorisasi berlaku 60 detik, terikat pada perintah yang diperiksa, dengan
tanda tangan HMAC-SHA256. String kanonik terdiri atas versi, `request_id`, tool, action, target ternormalisasi,
parameter (JSON), versi kebijakan, `issued_at` dan `expires_at`; setiap bidang diawali panjangnya. Implementasi PHP
(`CanonicalString`, `HmacSignatureVerifier`) adalah porting dari `signing.py` milik backend dan dibuktikan identik
byte-per-byte dengan vektor uji backend (`docs/signing/vectors.json`).

### 3.6.3 ExecutionGate

Perintah baru dieksekusi bila semuanya terpenuhi: keputusan asli dari backend dan ALLOW; tool, action, target dan
parameter **identik** dengan yang diperiksa; masa berlaku belum lewat; tanda tangan valid; dan `request_id` belum pernah
dipakai (perlindungan *replay*, `Cache::add` atomik). Bila otorisasi kedaluwarsa saat pengguna menekan Execute, perintah
**tidak** dijalankan: perintah yang sama divalidasi ulang dengan `request_id` baru sebagai aksi tertunda baru, dan
pengguna harus mengonfirmasi lagi (bagian 3.6.6).

### 3.6.4 Eksekusi tanpa shell

`ExecutionService` memakai Symfony Process dengan array argumen. Fungsi shell (`exec`, `shell_exec`, `system`,
`passthru`, `popen`, `proc_open`, backtick) dilarang dan dijaga oleh tes arsitektur (`tests/Unit/ArchTest.php`). Proses
anak hanya menerima variabel lingkungan `PATH` dan `LANG`, dengan batas waktu dan batas ukuran keluaran 1 MB. Susunan argumen adalah `[binary, ...parameters, target]` untuk tool
jaringan dan `[binary, ...parameters]` untuk tool lokal (bagian 3.6.7).

### 3.6.5 Rahasia dan identitas

Token API dan *signing secret* dibaca hanya dari berkas dengan mode 600 melalui `SecretFileReader`, tidak pernah
dicetak, dicatat atau di-*commit*. Identitas pengguna aplikasi bersifat lokal (`activity_logs.user_id`) dan tidak pernah
dikirim ke VM 2; `requested_by` selalu `laravel-app`.

### 3.6.6 Konfirmasi pengguna sebelum eksekusi

Desain ini ditetapkan Dio bersama pembimbing (28 Nov 2026): sebelum eksekusi, pengguna **selalu** memilih Execute, Edit,
atau Cancel. Alasannya: keluaran LLM tidak tepercaya sehingga pengguna perlu melihat daftar argumen persis yang akan
dijalankan beserta alasan keputusan; pengguna dapat memperbaiki perintah tanpa meminta LLM mengulang; dan setiap
perubahan tetap harus melewati Scope Enforcer. Konfirmasi manusia **menambah** kontrol, tidak menggantikan Scope
Enforcer maupun gerbang.

| Keputusan | Tombol |
|---|---|
| ALLOW | Execute, Edit, Cancel |
| WARNING | Edit, Cancel (eksekusi tetap ditahan) |
| DENY dan gagal-tertutup | Edit, Cancel |

- **Status di server.** Aksi tertunda (id ULID, pemilik, keputusan, alasan, otorisasi bertanda tangan, masa berlaku,
  status `pending`, `executed`, `refused`, `cancelled`, `superseded`, `expired`, dan `parent_id`) disimpan di basis data.
  Browser hanya mengirim id aksi, token CSRF dan, untuk Edit, `target` serta `parameters`. Tanda tangan tidak pernah
  dikirim ke browser. Hanya pemilik yang dapat bertindak; selain pemilik mendapat 404.
- **Execute** mengklaim aksi secara atomik (`UPDATE ... WHERE status = 'pending'`), sehingga klik ganda atau dua tab
  hanya menjalankan satu kali (yang lain 409). Lalu `ExecutionGate` memverifikasi ulang keputusan tersimpan, termasuk
  tanda tangan HMAC atas perintah tersimpan, sehingga mengubah basis data langsung tidak membuat perintah dapat
  dieksekusi. Hanya ALLOW yang dapat dijalankan (selain itu 403).
- **Edit** hanya mengubah `target` dan `parameters`; `tool` dan `action` tidak dapat diubah karena itu permintaan baru.
  Tanpa LLM, hasil edit selalu divalidasi ulang dengan `request_id` baru, sehingga tanda tangan lama tidak pernah
  berlaku untuk perintah baru. Aksi lama menjadi `superseded`. Laravel hanya memeriksa struktur (tipe dan batas panjang
  sesuai kontrak VM 2), bukan scope.
- **Kedaluwarsa.** Otorisasi berlaku 60 detik. Jika lewat saat Execute, aksi lama menjadi `expired` dan tidak dijalankan;
  validasi ulang menghasilkan aksi baru yang harus dikonfirmasi lagi.
- **Cancel** membuat aksi `cancelled`; Execute sesudahnya ditolak (409).
- Setiap transisi (`confirmed`, `cancelled`, `edited`, `superseded`, `expired`, `revalidated`) tercatat di riwayat.
- Bidang `reason_details` dan `checks` dari VM 2 hanya untuk tampilan: dibaca longgar, tidak pernah dipakai untuk
  memutuskan dan bukan bagian tanda tangan. Bila kosong pada ALLOW, antarmuka menyatakan bahwa tidak ada alasan rinci,
  bukan membuat alasan.

Kontrak JSON untuk antarmuka ada di `docs/frontend-contract.md`.

### 3.6.7 Aksi lokal, deteksi tool, dan versi tool

Sejak 2026-11-29 katalog memuat perintah dasar Linux yang hanya membaca keadaan mesin sendiri (`ip`, `ss`, `hostname`,
`pwd`, `whoami`, `id`, `date`, `uptime`, `uname`, `df`, `free`, `ifconfig`, `arp`, `netstat`, `route`), serta `ping` dan
`tracepath`. Tool lokal memakai action `local_info` dan target sentinel `local`; `ping` memakai `connectivity_check` dan
`tracepath` memakai `trace_path`. Kontrak ke VM 2 tidak berubah: `local` dikirim sebagai `target` biasa dan ikut dalam
tanda tangan seperti target lain, dan `TargetCanonicalizer` membiarkannya. Yang berbeda hanya susunan argumen. Entri
katalog (bukan LLM dan bukan nilai target dari respons) menandai sebuah tool sebagai `local`, sehingga `ExecutionService`
menjalankan `[binary, ...parameters]` tanpa `local`. Dua invarian lokal menolak argumen yang tidak dimaksudkan: tool lokal
hanya berjalan dengan target `local`, dan tool jaringan tidak pernah berjalan dengan target `local`. Menukar `local` menjadi
IP setelah otorisasi ditolak gerbang (`CommandMismatch`). `tcpdump` tidak ada di katalog; bila diminta, perintahnya tetap
dikirim ke VM 2 dan ditolak di sana.

`ToolAvailability` memeriksa apakah binary tool yang ada di katalog terpasang. Bila tidak, tombol Execute tidak ditawarkan,
Execute ditolak server dengan status `tool_not_installed` tanpa mengambil klaim atas aksi, dan pengguna diberi saran instal
berupa teks (`sudo apt install <paket>`) yang disusun dari field `package` katalog, bukan dari LLM. Aplikasi tidak pernah
menginstal apa pun dan tidak memanggil `apt` atau `sudo`. DENY dan tool di luar katalog tidak pernah mendapat saran instal.
Setelah pengguna menginstal sendiri dan memuat ulang halaman, Execute aktif lagi tanpa validasi ulang selama otorisasi belum
kedaluwarsa. Setelah sebuah perintah berjalan, baris pertama keluaran versi tool (argumen versi tetap dari katalog) dicatat
di `activity_logs.tool_version` hanya untuk audit; kegagalannya diabaikan dan tidak mengubah hasil.

### 3.6.8 Profil kebijakan dan peran admin (bagian baca)

Scope Enforcer di VM 2 menyimpan kebijakan sebagai profil bernomor versi (Standar 1, Standar 2 dan versi unggahan), dengan satu
penunjuk aktif. Pada 2026-11-29 profil aktif adalah `standard-2` versi 2.1.0. Sisi VM 1 membangun bagian **baca** saja:

- **Metadata keputusan.** Setiap respons validasi kini memuat `profile_id` dan `policy_sha256`. Klien memeriksa bentuknya (id profil
  polos, 64 karakter heksadesimal) dan membuang nilai yang tidak wajar menjadi kosong tanpa memperbaikinya. Nilainya disimpan di
  riwayat dan di aksi tertunda serta ditampilkan di panel validasi, halaman Status dan Decision summary. Ini hanya untuk audit dan
  tampilan: tidak masuk tanda tangan v1 dan tidak memengaruhi keputusan maupun gerbang.
- **Klien admin baca-saja.** `ScopeEnforcerAdminClient` terpisah dari `ScopeEnforcerClient`: memakai berkas token admin sendiri
  (mode 600, tidak pernah di `.env`), hanya membaca `GET /admin/v1/active` dan `GET /admin/v1/policies`, memeriksa setiap bentuk
  respons dengan ketat, dan setiap kegagalan menjadi status berlabel (token belum dikonfigurasi, ditolak, tidak terjangkau, format tidak
  dikenal), bukan galat. Validasi, gerbang dan eksekusi tidak pernah memakainya.
- **Halaman Profil.** Menampilkan profil aktif resmi (versi, SHA-256, siapa dan kapan diaktifkan, alasan, status layanan yang berjalan)
  dan semua versi per profil, serta peringatan bila validasi terakhir pengguna diputuskan di bawah profil atau berkas kebijakan yang
  berbeda dari penunjuk aktif, atau bila layanan yang berjalan tidak memuat apa yang ditunjuk penunjuk.
- **Peran admin.** Kolom `users.is_admin` (keputusan 2026-11-29, hanya untuk pengelolaan profil) diubah hanya lewat perintah artisan di
  VM 1, tidak dapat di-*mass-assign* dan tidak dapat diminta saat pendaftaran. Middleware `admin` membacanya dari basis data pada
  setiap permintaan dan memberi 403 pada selain admin aktif. Peran ini tidak memberi akses ke log akun lain.

Yang **belum dibangun**: unggah, validasi tanpa simpan, aktifkan, arsipkan, hapus, riwayat versi, panduan, uji evaluasi, dan
penerimaan tanda tangan `auth_version` 2. Itu menunggu kontrak tulis API admin dan vektor uji tanda tangan v2 dari VM 2, dan
dicatat sebagai pekerjaan lanjutan (5.4).

## 3.7 Kebijakan Scope Enforcer

Kebijakan aktif adalah versi **2.1.0** (sejak 2026-11-29, dilaporkan oleh pengelola VM 2; sebelumnya 2.0.2 sejak
2026-11-23), berbasis *flag* dan *default-deny*. Kebijakan memuat 23 tool. Enam tool pengintaian awal tidak berubah sejak
2.0.2: whois, dig, nslookup, host, nmap (`service_detection` dan `port_scan`) dan traceroute. Ditambahkan perintah dasar
Linux: ping (`connectivity_check`); ip, ss, hostname, ifconfig, arp, netstat, route, pwd, whoami, id, date, uptime, uname, df
dan free (`local_info`, target `local`); serta tcpdump (`packet_capture`) yang selalu DENY. `tracepath` tidak ada di kebijakan,
sehingga ditolak. Sentinel `local` hanya diterima aksi `local_info` dan bukan target yang diizinkan. Parameter atau nilai
yang tidak dikenal ditolak. Untuk `nmap -p`: sampai 1000 port ALLOW, 1001–5000 WARNING, di atasnya serta `-p-` DENY. Target
jaringan yang terdaftar adalah alias lab `10.99.99.1` dan alamat dokumentasi `192.0.2.1`. Kebijakan adalah milik pengelola
backend dan tidak direplikasi di kode Laravel; pengetahuan tool di sisi Laravel hanya berupa katalog sementara
`config/tools.php` (panduan untuk LLM, nama *binary*, bentuk argumen, dan teks saran paket).

## 3.8 Lingkungan Uji

Lab: alias `10.99.99.1/32` pada antarmuka *loopback* dengan server web statis di port 8080 (bukan Docker), serta DVWA
(`10.99.99.1:8081`) dan OWASP Juice Shop (`10.99.99.1:3000`) sebagai kontainer Podman *rootless* yang hanya terikat ke
alias itu. Hanya untuk pengintaian, tanpa eksploitasi. Lab tidak dibuat ulang otomatis setelah *reboot* (alias harus
dibuat lebih dulu, lalu `podman start dvwa juiceshop`). Pengujian tool lokal tidak memerlukan alias lab; `ping` ke
`10.99.99.1` memerlukannya.
Spesifikasi VM 1 (Parrot Security 7.4, kernel 7.1.13): 16 vCPU, RAM 15 GiB, PHP 8.4.28, Laravel 12.73.0, Ollama 0.40.6 dan
nmap 7.95. Spesifikasi VM 2 (Scope Enforcer, `192.168.140.20:8000`): Ubuntu 24.04.5 LTS, kernel 6.8.0-149-generic, 2 vCPU, RAM
1,9 GiB, Python 3.12.3, FastAPI 0.162.5, Pydantic 2.14.3, Uvicorn 0.54.0, Starlette 1.10.0 dan pytest 9.2.0. Versi paket
diambil pada 2026-11-29 dari *virtualenv* layanan `/opt/scope-enforcer/venv` secara *read-only*.

## 3.9 Antarmuka Pengguna

Tampilan *dashboard* gelap, responsif, tanpa CDN eksternal. Menu utama: Recon Workspace, Dashboard, Log dan Scope Enforcer; halaman
Validation Results, System Status dan Settings ada di *footer* sidebar. Lencana keputusan: ALLOW hijau, WARNING kuning, DENY merah.
Bila Scope Enforcer tidak terjangkau, UI menyatakan bahwa kondisi itu "diperlakukan sebagai DENY".
Setelah validasi, halaman hasil menampilkan tombol Execute, Edit, dan Cancel sesuai keputusan (bagian 3.6.6); antarmuka
ini dibangun dengan Blade, CSS dan JavaScript biasa dalam aplikasi yang sama.
Tab **Scope Enforcer** bersifat hanya-baca dan terdiri atas empat halaman: *Status* (kesehatan VM 2, mode gagal-tertutup,
versi kebijakan terakhir yang terlihat pada hasil validasi, waktu validasi terakhir, dan saklar eksekusi aktif atau tidak),
*Known tools* (katalog aplikasi: nama, action dan jenis target, tanpa jalur *binary*), *Decision summary* (jumlah ALLOW,
WARNING dan DENY untuk 24 jam, 7 hari dan seluruhnya, per tool, serta lima alasan terbanyak dari riwayat akun sendiri) dan
*Profiles* (profil aktif resmi dan semua versi tersimpan, dibaca dari API admin Scope Enforcer; lihat 3.6.8). Tab ini hanya
menampilkan data: tidak ada rute tulis, tidak ada rahasia yang tampil, dan kebijakan tidak dapat diubah dari sini. Versi kebijakan diberi label
"versi terakhir yang terlihat" karena `GET /health` hanya mengembalikan `{"status":"ok"}`.
Gambar 3.1 sampai 3.8 adalah tangkapan layar aplikasi yang berjalan dengan *execution kill switch* mati
(`EXECUTION_ENABLED=false`) pada riwayat pengujian lokal tanggal 28 November 2026 (saat itu kebijakan 2.0.2). Akun yang tampil adalah akun sementara dan basis datanya
adalah salinan; basis data aplikasi tidak diubah.

![Gambar 3.1 Halaman awal Recon Workspace](images/recon-workspace-home.png)

*Gambar 3.1 Halaman awal Recon Workspace: kotak instruksi bahasa alami, model lokal (Ollama) dan Scope Enforcer yang
dipakai (`192.168.140.20`, *fail-closed*).*

![Gambar 3.2 Keputusan ALLOW menunggu konfirmasi](images/recon-session-awaiting-confirmation.png)

*Gambar 3.2 Hasil validasi ALLOW: perintah yang diusulkan LLM, keputusan Scope Enforcer (risiko, versi kebijakan,
pemeriksaan) dan panel konfirmasi dengan tombol Execute, Edit dan Cancel. Belum ada yang dijalankan.*

![Gambar 3.3 Keputusan DENY](images/recon-session-deny.png)

*Gambar 3.3 Hasil validasi DENY untuk target di luar cakupan (`8.8.8.8`): alasan dari Scope Enforcer ditampilkan dan
perintah tidak dapat dijalankan; hanya Edit dan Cancel yang tersedia.*

![Gambar 3.4 Halaman Log](images/log.png)

*Gambar 3.4 Halaman Log: setiap permintaan, termasuk yang ditolak, dicatat dengan lencana keputusan (ALLOW, WARNING,
DENY), status hasil (Executed, Cancelled, Authorization expired, Superseded by an edit) serta tombol Archive dan
Delete.*

![Gambar 3.5 Detail validasi](images/validation-detail.png)

*Gambar 3.5 Detail validasi sebuah permintaan yang dieksekusi: perintah, keputusan dan pemeriksaan Scope Enforcer,
serta keluaran terminal (`exit 0`).*

![Gambar 3.6 Tab Scope Enforcer: Status](images/scope-enforcer-status.png)

*Gambar 3.6 Tab Scope Enforcer, halaman Status: kesehatan VM 2, mode gagal-tertutup, versi kebijakan terakhir yang terlihat
(bukan pernyataan resmi kebijakan aktif), waktu validasi terakhir dan status saklar eksekusi.*

![Gambar 3.7 Tab Scope Enforcer: Decision summary](images/scope-enforcer-decisions.png)

*Gambar 3.7 Tab Scope Enforcer, halaman Decision summary: jumlah keputusan per periode dan per tool serta alasan yang paling
sering muncul, dari riwayat akun yang sedang masuk.*

![Gambar 3.8 Tab Scope Enforcer: Profiles](images/scope-enforcer-profiles.png)

*Gambar 3.8 Tab Scope Enforcer, halaman Profiles: profil aktif resmi `standard-2` versi 2.1.0 dan dua versi tersimpan, dibaca dari
API admin Scope Enforcer. Halaman ini hanya membaca.*

