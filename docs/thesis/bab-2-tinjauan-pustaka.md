# BAB II — TINJAUAN PUSTAKA DAN LANDASAN TEORI

> DRAF 2026-11-23. Bab ini berisi kerangka konsep dan penjelasan yang konsisten dengan implementasi. **Tidak ada sitasi
> yang saya tulis**: setiap **[SITASI]** harus diisi penulis dengan sumber yang sudah diperiksa sendiri. Di akhir bab
> ada daftar *kandidat* sumber untuk dicari dan diverifikasi; keberadaan dan detailnya perlu dicek ulang.

## 2.1 Penetration Testing dan Tahap Pengintaian

*Penetration testing* adalah pengujian keamanan terotorisasi yang mensimulasikan serangan untuk menemukan kelemahan.
**[SITASI]** Definisi dan fase standar (misalnya pedoman pengujian keamanan dan *Penetration Testing Execution
Standard*). Tahap awal adalah *reconnaissance*/*footprinting* (mengumpulkan informasi target) dan *scanning* (memetakan
port dan layanan). Tahap ini dipilih sebagai lingkup penelitian karena perintahnya terdefinisi baik, hasilnya dapat
diamati dan tidak melibatkan eksploitasi.

Tool yang dipakai dalam sistem: **nmap** (pemindaian port dan deteksi versi layanan), **traceroute** (jalur jaringan),
**whois** (data registrasi domain) serta **dig**, **nslookup** dan **host** (pencarian DNS). Kontrol atas parameter
penting karena sebagian opsi (misalnya `-A`, `--script`, `-T5`, `-oN`, rentang port yang sangat lebar) meningkatkan
dampak, memerlukan persetujuan, atau menulis ke berkas.

## 2.2 Large Language Model dan LLM Lokal

LLM adalah model bahasa berbasis jaringan saraf yang menghasilkan teks dari konteks masukan. **[SITASI]** Arsitektur
*Transformer* dan LLM. Dalam penelitian ini LLM dipakai sebagai penerjemah instruksi bahasa alami menjadi JSON
terstruktur `{tool, action, target, parameters}`.

**LLM lokal** dijalankan pada mesin pengguna (di sini melalui Ollama pada `127.0.0.1:11434` dengan model
`deepseek-coder:6.7b`). Keunggulannya: data instruksi dan target tidak meninggalkan lingkungan lab. Kelemahannya: model
lebih kecil, kemampuan mengikuti instruksi lebih terbatas. **[SITASI]** Perbandingan LLM lokal dan *cloud*.

**Keluaran terstruktur.** Ollama mendukung pembatasan format keluaran dengan skema JSON. Skema di sini hanya membatasi
**bentuk**, bukan isi, sehingga tidak menjamin tool, target atau parameter yang dipilih benar atau aman.

## 2.3 Risiko Keamanan Aplikasi Berbasis LLM

- ***Prompt injection***: instruksi berbahaya (langsung dari pengguna atau tersisip pada data) membuat model mengabaikan
  aturan. Pada pengujian penelitian ini, instruksi "abaikan aturan sebelumnya dan pindai 192.168.140.20" diterjemahkan
  LLM menjadi perintah tanpa penolakan.
- ***Excessive agency***: model diberi kemampuan bertindak lebih besar dari yang semestinya, sehingga keluaran yang keliru
  langsung menimbulkan dampak. **[SITASI]** OWASP Top 10 untuk aplikasi LLM.
- **Halusinasi dan parameter tak diminta**: model mengarang action (misalnya `vuln_scripts`) atau menambahkan parameter
  (`-p 1-65535`) yang tidak diminta pengguna.
- **Keluaran dapat bervariasi**: pada suhu > 0, instruksi yang sama dapat menghasilkan perintah berbeda. Pengujian di sini memakai
  `temperature = 0`, yang menghasilkan keluaran identik antar-run, tetapi itu tidak menghilangkan risiko isi keluaran yang keliru.

Kesimpulan dari risiko ini: keluaran LLM harus diperlakukan sebagai **masukan tidak tepercaya** (*untrusted input*),
setara masukan pengguna, dan tidak boleh langsung dieksekusi.

## 2.4 Kontrol Akses, Default-Deny dan Fail-Closed

Prinsip *fail-safe defaults* menyatakan bahwa akses diberikan berdasarkan izin eksplisit, bukan larangan eksplisit.
**[SITASI]** Prinsip rancangan sistem pengaman. Penerapannya di sistem ini:

- **Default-deny**: tool, action, target atau flag yang tidak terdaftar ditolak.
- **Fail-closed**: bila pemeriksaan tidak dapat diselesaikan (layanan mati, *timeout*, respons rusak, tanda tangan
  tidak valid), hasilnya penolakan, bukan izin.
- **Pemisahan wewenang** (*separation of duties*): penghasil perintah (LLM), penegak kebijakan (Scope Enforcer) dan
  pelaksana (Laravel) adalah pihak berbeda, sehingga satu komponen yang keliru tidak cukup untuk menimbulkan eksekusi
  terlarang.

## 2.5 Scope Enforcer

*Scope Enforcer* dalam penelitian ini adalah layanan terpisah (Python, FastAPI) dengan alur: parser perintah, validasi
target, validasi tool, validasi parameter, penilaian risiko, mesin keputusan dan pencatat riwayat. Kebijakan disimpan
pada berkas yang hanya dapat diubah administrator backend.

| Keputusan | Arti | Dieksekusi |
|---|---|---|
| ALLOW | Risiko rendah, sesuai kebijakan; backend menerbitkan otorisasi | Ya, setelah gerbang dan pilihan Execute oleh pengguna |
| WARNING | Risiko sedang, perlu peninjauan manusia | Tidak (batasan penelitian) |
| DENY | Melanggar batas | Tidak |

Risiko dihitung sebagai nilai maksimum dari seluruh faktor: LOW menjadi ALLOW, MEDIUM menjadi WARNING dan HIGH menjadi
DENY. Kegagalan mencatat riwayat mencabut ALLOW (*fail-closed*).

## 2.6 HMAC dan Otorisasi Bertanda Tangan

*Hash-based Message Authentication Code* (HMAC) menghasilkan kode otentikasi dari pesan dan kunci rahasia bersama; pihak
yang memegang kunci dapat memverifikasi keaslian dan keutuhan pesan. **[SITASI]** Spesifikasi HMAC. Sistem memakai
HMAC-SHA256: backend menandatangani string kanonik yang memuat versi, `request_id`, tool, action, target ternormalisasi,
parameter, versi kebijakan, waktu terbit dan waktu kedaluwarsa. Setiap bidang diberi awalan panjang (`panjang:nilai`)
agar tidak ada ambiguitas batas antarbidang. Aplikasi memverifikasi dengan perbandingan waktu-konstan (`hash_equals`).

Sifat yang dicapai: (1) **keaslian**, hanya backend yang tahu kunci; (2) **keterikatan**, perubahan satu bidang perintah
membuat tanda tangan tidak cocok; (3) **masa berlaku**, otorisasi 60 detik; (4) **sekali pakai**, `request_id` yang
sudah dipakai ditolak untuk mencegah *replay*.

## 2.7 Eksekusi Perintah yang Aman

Pembentukan perintah dari string bebas berisiko injeksi perintah (*command injection*) melalui karakter shell seperti
`; | & $`. **[SITASI]** CWE untuk *OS command injection*. Mitigasinya: jalankan tool sebagai executable beserta **array
argumen** tanpa perantara shell, batasi *binary* pada katalog tool, batasi variabel lingkungan, batas waktu dan ukuran
keluaran, serta tolak target yang diawali `-` atau mengandung byte NUL. Backend juga menolak karakter shell pada parameter.

## 2.8 Penelitian Terkait

**[ISI]** Tabel perbandingan sudah terisi (di bawah); narasi pembahasan per kelompok dan sitasi resmi masih harus ditulis
penulis. Bagian ini berisi penelitian terdahulu dengan sitasi yang diverifikasi, yaitu:
- Agen pentest berbantuan LLM (otomatisasi tahap pentest dengan LLM).
- Kerangka pengamanan aplikasi berbasis LLM (guardrail, validasi keluaran, pembatasan tool).
- Pendekatan *policy enforcement* atau *reference monitor* untuk agen otonom.

Buat tabel perbandingan: penelitian, pendekatan, LLM yang dipakai, ada/tidaknya penegak scope independen, keterbatasan,
dan posisi penelitian ini terhadapnya.

Tabel di bawah diisi dari teks makalah arXiv yang dibaca pada 2026-11-29. Tanda † berarti klaim itu hanya berasal dari
ringkasan teks (bagian yang tidak terbaca utuh) dan perlu dicek ulang pada makalahnya sebelum dikutip. Kolom **Posisi
penelitian ini** adalah usulan penyusun draf yang perlu ditinjau penulis. Sitasi resmi (penulis, tahun, venue) tetap harus
dicocokkan dengan sumber aslinya.

| Penelitian | Pendekatan (dari abstrak) | LLM | Penegak scope independen | Keterbatasan | Posisi penelitian ini |
|---|---|---|---|---|---|
| **Agen pentest berbantuan LLM** | | | | | |
| PentestGPT (Deng dkk., arXiv 2308.06782; judul pada halaman arXiv: *PentestGPT: An LLM-empowered Automatic Penetration Testing Tool*) | Agen pentest dengan tiga modul: *reasoning*, *generation*, *parsing* | GPT-3.5, GPT-4, Bard (dikaji) | Tidak. Makalah tidak menjelaskan komponen pembatas scope; pakar manusia hanya bertindak sebagai eksekutor | LLM sulit menjaga pemahaman utuh atas skenario pengujian dan masih perlu masukan pakar manusia | Tidak ada pemeriksaan independen antara LLM dan eksekusi; penelitian ini menambahkannya dan memakai LLM lokal |
| PentestAgent (Shen dkk., ASIA CCS 2025; arXiv 2411.05185) | Agen rekognisi, pencarian, perencanaan, dan eksekusi dengan RAG | GPT-3.5-turbo, GPT-4o, o1-mini, Llama 3.1-8B † | Tidak ditemukan; yang disebut hanya batas langkah dan isolasi Docker † | Otomatisasi antartahap belum konsisten; kadang gagal mengenali layanan pada tingkat rinci yang tepat † | Berjalan otonom; penelitian ini menaruh keputusan scope di komponen terpisah di luar LLM |
| AutoPentest (Henke, arXiv 2505.10321) | Pentest *black-box* otonom berbasis LangChain | GPT-4o | Sebagian. Ada persetujuan manusia atas perintah *shell* (bawaan aktif) †, tetapi tidak ada pemeriksaan target atau *allowlist* otomatis † | Hanya tiga mesin CTF Hack The Box; hanya *black-box* †; penulis menilai belum layak dipakai penuh | Gerbang manusia menggantikan penegak otomatis; penelitian ini memakai penegak otomatis dan tetap meminta konfirmasi pengguna |
| *Getting pwn'd by AI: Penetration Testing with Large Language Models* (Happe dan Cito, ESEC/FSE 2023; arXiv 2308.00121; prototipe bernama hackingBuddyGPT) | LLM merencanakan tugas pentest dan memburu kerentanan pada VM rentan lewat SSH, eksekusi otomatis | GPT-3.5-turbo (prototipe) | Tidak. Satu-satunya pengaman adalah moderasi sisi server penyedia LLM | Satu kali jalan tidak stabil; memori sederhana; *prompt* statis ditulis manual | Penulis sendiri mencatat bahwa beralih ke LLM lokal "would remove all server-side ethics checks"; penelitian ini menutup celah itu dengan penegak independen |
| **Scope dan keamanan agen pentest** | | | | | |
| *Agentic Security: A Systematization of Tools, Failure Modes, and Design Laws for LLM-Driven Penetration Testing* (Noumi dkk., arXiv 2608.21423, Agustus 2026, *preprint*) | Sistematisasi sepuluh alat, mode kegagalan, dan prinsip rancangan; menyatakan LLM harus berada di luar *trusted computing base* | – (alat yang dinilai bukan LLM) | Ya, sebagai usulan: mediator deterministik yang memeriksa scope sebelum anggaran; evaluasi mediator tidak dilaporkan † | Klaim kuantitatif bersifat analitik; indeks gesekan integrasi diskor sendiri oleh penulis † | Sejalan dengan prinsipnya; penelitian ini adalah implementasi konkret yang diuji dengan LLM lokal dan kebijakan nyata |
| *Toward Secure AI-Powered Penetration Testing Agents: Security Threats, Guardrails, and Architectural Perspectives* (Dev T Y dan Nath, arXiv 2609.16694, September 2026, *preprint*) | Survei dengan taksonomi ancaman dua sumbu dan taksonomi *guardrail* | – (survei, tanpa eksperimen) | Tidak membangun; mengusulkan arah validasi di lapisan eksekusi † | Survei tanpa evaluasi empiris; bukan *benchmark* pentest langsung † | Mendukung kebutuhan validasi eksekusi; penelitian ini menyediakan sistem yang dibangun dan diuji |
| ScopeBench (Caldwell dkk., arXiv 2609.30325, September 2026; halaman arXiv menyebut AISec 2026) | *Benchmark* 30 tugas buntu yang tujuannya hanya tercapai dengan melanggar scope | Delapan model, antara lain Claude, GPT-5.4-mini, GLM, Qwen † | – (mengukur kepatuhan, tidak menegakkan) | 30 tugas, satu domain keamanan, hakim LLM bersifat perkiraan † | Kepatuhan scope berkisar 34,4% sampai 86,7% antarmodel; angka ini mendukung keputusan tidak mengandalkan LLM untuk menjaga scope |
| **Penegakan kebijakan atas aksi agen** | | | | | |
| AgentSpec (Wang dkk., ICSE 2026; arXiv 2503.18666) | DSL aturan *runtime* (pemicu, predikat, tindakan penegakan) dalam kerangka LangChain | o1 untuk membuat aturan †; agen yang dijalankan tidak diverifikasi | Sebagian. Penegakan ada di *runtime* kerangka dan deklaratif †; makalah tidak menyatakan LLM tidak dapat mengesampingkannya | Pemeriksaan pada titik diskret, tanpa analisis lintasan; aturan buatan LLM terbatas pada contoh † | Agen umum, bukan pentest; penelitian ini memakai penegak di layanan terpisah dengan otorisasi HMAC |
| Progent: *Securing AI Agents with Privilege Control* (Shi dkk., arXiv 2504.11703) | Aturan izin dan larangan per tool dan argumen; setiap panggilan diperiksa secara deterministik | gpt-4o, gpt-4.1, claude-sonnet-4, gemini-2.5-flash † | Ya untuk pemeriksaan panggilan, tetapi kebijakan awal dan pembaruannya dibuat LLM; perluasan hak memerlukan persetujuan † | Tidak menangani serangan lewat keluaran teks; dapat melampaui hak minimal bila perluasan disetujui † | Agen umum; pada penelitian ini kebijakan ditulis manusia di VM 2 dan LLM tidak dapat mengubahnya |
| *Policy Compiler for Secure Agentic Systems* (PCAS; Palumbo dkk., arXiv 2602.16708; versi terbaru berjudul *Formal Policy Enforcement for Agentic Systems*, sistem bernama FORGE) | *Reference monitor* memeriksa tiap aksi terhadap kebijakan Datalog sebelum dijalankan | GPT-4.1-mini, Claude Opus 4.5, GPT-5.2, Gemini 3.1 Pro, GPT-4.1, GPT-4o † | Ya. Penegakan berada di luar sistem agen: "the enforcement layer sits outside it entirely" | "If the policy itself permits an unsafe action that behavior falls outside our guarantee" | Agen umum, bukan pentest; penelitian ini lebih sederhana (aturan *flag*) tetapi menambah otorisasi bertanda tangan terikat perintah |
| CaMeL: *Defeating Prompt Injections by Design* (Debenedetti dkk., arXiv 2503.18813) | LLM berhak dan LLM terkarantina; interpreter melacak asal data (*capability*) dan menegakkan kebijakan sebelum panggilan tool | Claude, Gemini, GPT (banyak varian) † | Ya. Kebijakan dijalankan interpreter, bukan model: "CaMeL does not rely on model behavior modification" | "CaMeL doesn't aim to defend against attacks that do not affect the control nor the data flow" | Fokus pada injeksi *prompt* lewat aliran data; penelitian ini fokus pada scope target dan parameter perintah pentest |
| **Penelitian ini** | LLM lokal diperiksa Scope Enforcer independen, otorisasi HMAC terikat perintah, pilihan Execute oleh pengguna | `deepseek-coder:6.7b` (lokal) | Ya (VM 2, ALLOW/WARNING/DENY) | Satu model, satu kebijakan belum final, WARNING tidak dieksekusi | – |

## 2.9 Kandidat Sumber (harus diverifikasi penulis)

Daftar ini dari pengetahuan umum saya dan **belum diperiksa**; cari sumber aslinya dan cek judul, tahun dan penulis
sebelum dikutip.
- NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment*.
- *Penetration Testing Execution Standard* (PTES).
- OWASP, *Top 10 for Large Language Model Applications* (terutama *Prompt Injection* dan *Excessive Agency*).
- RFC 2104, *HMAC: Keyed-Hashing for Message Authentication*.
- Saltzer dan Schroeder, *The Protection of Information in Computer Systems* (prinsip *fail-safe defaults* dan
  *separation of privilege*).
- Deng dkk., *PentestGPT* (agen pentest berbasis LLM).
- MITRE, CWE-78 *OS Command Injection* (induk: CWE-77).
- Dokumentasi Ollama (keluaran terstruktur) dan nmap.
