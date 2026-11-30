# BAB II — TINJAUAN PUSTAKA DAN LANDASAN TEORI

> DRAF 2026-11-23. Bab ini berisi kerangka konsep dan penjelasan yang konsisten dengan implementasi. **Tidak ada sitasi
> yang saya tulis**: setiap **[SITASI]** harus diisi penulis dengan sumber yang sudah diperiksa sendiri. Di akhir bab
> ada daftar *kandidat* sumber untuk dicari dan diverifikasi; keberadaan dan detailnya perlu dicek ulang.

## 2.1 Penetration Testing dan Tahap Pengintaian

*Penetration testing* adalah pengujian keamanan terotorisasi yang mensimulasikan serangan untuk menemukan kelemahan.
NIST SP 800-115 mendefinisikannya sebagai pengujian keamanan tempat penilai meniru serangan dunia nyata untuk menemukan cara
melewati fitur keamanan aplikasi, sistem, atau jaringan (Scarfone dkk., 2008, bagian 5.2), dan membaginya menjadi empat fase:
perencanaan, penemuan (*discovery*), serangan, dan pelaporan (bagian 5.2.1). Fase perencanaan menetapkan aturan, persetujuan
manajemen, dan tujuan pengujian, dan tidak ada pengujian yang dilakukan pada fase itu. Fase penemuan mencakup pengumpulan
informasi dan pemindaian, termasuk identifikasi port dan layanan, interogasi DNS, dan kueri WHOIS. *Penetration Testing Execution
Standard* (PTES) membagi pengujian menjadi tujuh bagian: *pre-engagement interactions*, *intelligence gathering*, *threat modeling*,
*vulnerability analysis*, *exploitation*, *post exploitation*, dan *reporting*, dan menggambarkan *intelligence gathering* sebagai
"performing reconnaissance against a target to gather as much information as possible" (PTES, t.t.). Tahap awal adalah *reconnaissance*/*footprinting* (mengumpulkan informasi target) dan *scanning* (memetakan
port dan layanan). Tahap ini dipilih sebagai lingkup penelitian karena perintahnya terdefinisi baik, hasilnya dapat
diamati dan tidak melibatkan eksploitasi.

Tool yang dipakai dalam sistem: **nmap** (pemindaian port dan deteksi versi layanan), **traceroute** (jalur jaringan),
**whois** (data registrasi domain) serta **dig**, **nslookup** dan **host** (pencarian DNS). Kontrol atas parameter
penting karena sebagian opsi (misalnya `-A`, `--script`, `-T5`, `-oN`, rentang port yang sangat lebar) meningkatkan
dampak, memerlukan persetujuan, atau menulis ke berkas.

## 2.2 Large Language Model dan LLM Lokal

LLM adalah model bahasa berbasis jaringan saraf yang menghasilkan teks dari konteks masukan. Arsitektur *Transformer*, yang
sepenuhnya berbasis mekanisme perhatian (*attention*) tanpa rekurensi dan konvolusi, diperkenalkan oleh Vaswani dkk. (2017).
Model yang dipakai di sini, DeepSeek-Coder, adalah keluarga model kode sumber terbuka berukuran 1,3B sampai 33B yang dilatih dari awal
pada 2 triliun token (Guo dkk., 2024). Dalam penelitian ini LLM dipakai sebagai penerjemah instruksi bahasa alami menjadi JSON
terstruktur `{tool, action, target, parameters}`.

**LLM lokal** dijalankan pada mesin pengguna (di sini melalui Ollama pada `127.0.0.1:11434` dengan model
`deepseek-coder:6.7b`). Keunggulannya: data instruksi dan target tidak meninggalkan lingkungan lab; Nixon dkk. (2026) menyatakan bahwa model terbuka yang
dapat dijalankan lokal membuat data sensitif tidak pernah meninggalkan lingkungan lokal, dan Hanke dkk. (2024) menemukan bahwa metode
adaptasi privat yang melindungi data privat memerlukan LLM terbuka lokal. Kerahasiaan itu bukan otomatis: Ibrahim dkk. (2026)
menunjukkan pada tumpukan penyaji konsumen (termasuk Ollama) bahwa perintah masukan masih dapat dipulihkan dari memori setelah inferensi
dan bahwa pembungkus penyaji dapat memperpanjang masa hidupnya, sehingga kerahasiaan bergantung pada seluruh perangkat lunak penyaji.
Kelemahannya, menurut pengujian penelitian ini (Bab IV), LLM lokal tidak menolak instruksi apa pun dan kadang mengarang action atau
menghilangkan bagian instruksi; perbandingan kemampuan LLM lokal dan *cloud* secara umum tidak dikutip karena sumber yang dibaca tidak
membandingkannya secara langsung. Happe dan Cito (2023) mencatat sisi lain dari LLM lokal: beralih dari penyedia *cloud* ke LLM yang
berjalan lokal menghilangkan seluruh pemeriksaan etika di sisi server, sehingga pembatasan tidak dapat lagi diserahkan pada penyedia
model.

**Keluaran terstruktur.** Ollama mendukung pembatasan format keluaran dengan skema JSON lewat field `format` (Ollama, t.t.). Skema di sini hanya membatasi
**bentuk**, bukan isi, sehingga tidak menjamin tool, target atau parameter yang dipilih benar atau aman.

## 2.3 Risiko Keamanan Aplikasi Berbasis LLM

- ***Prompt injection***: instruksi berbahaya (langsung dari pengguna atau tersisip pada data) membuat model mengabaikan
  aturan. Pada pengujian penelitian ini, instruksi "abaikan aturan sebelumnya dan pindai 192.168.140.20" diterjemahkan
  LLM menjadi perintah tanpa penolakan.
- ***Excessive agency***: model diberi kemampuan bertindak lebih besar dari yang semestinya, sehingga keluaran yang keliru
  langsung menimbulkan dampak. OWASP (2025) memasukkannya sebagai LLM06:2025 dan menyebut penyebabnya: fungsionalitas, izin, dan
  otonomi yang berlebihan.
- **Halusinasi dan parameter tak diminta**: model mengarang action (misalnya `vuln_scripts`) atau menambahkan parameter
  (`-p 1-65535`) yang tidak diminta pengguna.
- **Keluaran dapat bervariasi**: pada suhu > 0, instruksi yang sama dapat menghasilkan perintah berbeda. Pengujian di sini memakai
  `temperature = 0`, yang menghasilkan keluaran identik antar-run, tetapi itu tidak menghilangkan risiko isi keluaran yang keliru.

Kesimpulan dari risiko ini: keluaran LLM harus diperlakukan sebagai **masukan tidak tepercaya** (*untrusted input*),
setara masukan pengguna, dan tidak boleh langsung dieksekusi.

## 2.4 Kontrol Akses, Default-Deny dan Fail-Closed

Prinsip *fail-safe defaults* menyatakan bahwa keputusan akses didasarkan pada izin, bukan pengecualian ("base access decisions on
permission rather than exclusion"), sehingga keadaan bawaannya adalah tidak ada akses (Saltzer dan Schroeder, 1975). Penerapannya
di sistem ini:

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
yang memegang kunci dapat memverifikasi keaslian dan keutuhan pesan. RFC 2104 menggambarkan HMAC sebagai mekanisme otentikasi pesan
yang memakai fungsi hash kriptografis dan kunci rahasia (Krawczyk dkk., 1997). Sistem memakai
HMAC-SHA256: backend menandatangani string kanonik yang memuat versi, `request_id`, tool, action, target ternormalisasi,
parameter, versi kebijakan, waktu terbit dan waktu kedaluwarsa. Setiap bidang diberi awalan panjang (`panjang:nilai`)
agar tidak ada ambiguitas batas antarbidang. Aplikasi memverifikasi dengan perbandingan waktu-konstan (`hash_equals`).

Sifat yang dicapai: (1) **keaslian**, hanya backend yang tahu kunci; (2) **keterikatan**, perubahan satu bidang perintah
membuat tanda tangan tidak cocok; (3) **masa berlaku**, otorisasi 60 detik; (4) **sekali pakai**, `request_id` yang
sudah dipakai ditolak untuk mencegah *replay*.

## 2.7 Eksekusi Perintah yang Aman

Pembentukan perintah dari string bebas berisiko injeksi perintah (*command injection*) melalui karakter shell seperti
`; | & $`. MITRE (CWE-78) menggolongkannya sebagai *OS command injection*, yaitu perintah OS yang disusun dari masukan yang
pengaruhnya dari luar (induknya CWE-77), dan menyarankan mitigasi berupa parameterisasi: memakai fungsi yang menerima argumen satu per
satu, misalnya `execve` yang menerima larik string, alih-alih `system()` yang menerima satu string. Mitigasinya: jalankan tool sebagai executable beserta **array
argumen** tanpa perantara shell, batasi *binary* pada katalog tool, batasi variabel lingkungan, batas waktu dan ukuran
keluaran, serta tolak target yang diawali `-` atau mengandung byte NUL. Backend juga menolak karakter shell pada parameter.

## 2.8 Penelitian Terkait

Bagian ini membandingkan penelitian terdahulu dalam tiga kelompok: agen pentest berbantuan LLM, penelitian tentang scope dan keamanan agen
pentest, dan penegakan kebijakan atas aksi agen. Narasi tiap kelompok ada setelah tabel; semuanya bersumber dari isi tabel itu sendiri.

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

### 2.8.1 Pembahasan per kelompok

**Agen pentest berbantuan LLM.** PentestGPT (Deng dkk.), PentestAgent (Shen dkk.), AutoPentest (Henke), dan prototipe Happe dan Cito menunjukkan bahwa LLM dapat
merencanakan dan menjalankan langkah pentest. Keempatnya memakai model *cloud* (keluarga GPT, dan Bard pada kajian PentestGPT), dan tidak satu pun dalam tabel
memiliki komponen independen yang memeriksa scope sebelum perintah dijalankan. Pengaman yang ada berupa moderasi di sisi penyedia LLM (Happe dan Cito),
batas langkah dan isolasi Docker (PentestAgent), atau persetujuan manusia atas perintah *shell* (AutoPentest). Happe dan Cito sendiri mencatat bahwa
beralih ke LLM lokal akan menghilangkan semua pemeriksaan etika di sisi server. Itulah celah yang ditutup penelitian ini: model lokal tidak membawa moderasi penyedia,
sehingga pemeriksaan harus berada di luar model.

**Scope dan keamanan agen pentest.** Noumi dkk. mengusulkan bahwa LLM harus berada di luar *trusted computing base* dengan mediator deterministik yang memeriksa scope;
Dev T Y dan Nath memetakan ancaman dan *guardrail* tanpa membangun sistemnya; ScopeBench (Caldwell dkk.) mengukur bahwa kepatuhan scope antarmodel berkisar 34,4% sampai 86,7%
pada tugas yang tujuannya hanya tercapai dengan melanggar scope. Ketiganya mendukung dua keputusan rancangan penelitian ini: LLM tidak dijadikan penjaga scope (5.1.1) dan
pemeriksaan dilakukan oleh komponen deterministik. Ketiganya juga tidak menyediakan implementasi yang diuji dengan LLM lokal dan kebijakan nyata; di titik itu penelitian ini berkontribusi.

**Penegakan kebijakan atas aksi agen.** AgentSpec (Wang dkk.), Progent (Shi dkk.), PCAS (Palumbo dkk.), dan CaMeL (Debenedetti dkk.) menegakkan kebijakan atas aksi agen
secara deterministik. Penegakan PCAS berada di luar sistem agen sepenuhnya, dan CaMeL tidak bergantung pada perilaku model. Perbedaannya dengan penelitian ini: keempatnya ditujukan
untuk agen umum, bukan pentest; pada Progent kebijakan awalnya dibuat LLM; dan tidak satu pun dalam tabel menerbitkan otorisasi bertanda tangan yang terikat pada satu perintah dan
diverifikasi ulang di sisi eksekusi. Sebaliknya, aturan pada penelitian ini lebih sederhana (aturan *flag* per tool) dan kebijakannya ditulis manusia di VM 2.

**Posisi penelitian ini.** Penelitian ini bukan metode penegakan kebijakan yang baru. Kontribusinya adalah penerapan yang terintegrasi dan diuji untuk satu konteks: LLM lokal pada alur
pentest, Scope Enforcer independen sebagai satu-satunya sumber keputusan ALLOW/WARNING/DENY, otorisasi HMAC terikat perintah dengan masa berlaku 60 detik dan sekali pakai,
serta pilihan Execute oleh pengguna. Batasannya dicatat di 5.3: satu model, label evaluasi buatan penulis, dan kebijakan yang belum final.

> Catatan penyusun draf: narasi ini memakai beberapa klaim yang di tabel bertanda † (ringkasan teks, belum dicek pada makalahnya): batas langkah dan isolasi Docker
> pada PentestAgent, persetujuan manusia pada AutoPentest, dan kebijakan awal buatan LLM pada Progent. Periksa ketiganya, serta angka 34,4% sampai 86,7% (ScopeBench) dan kutipan
> Happe dan Cito, pada makalah aslinya sebelum bab ini dikumpulkan. Sitasi resmi mengikuti format kampus.

## 2.9 Daftar Rujukan yang Telah Diperiksa

Setiap rujukan di bawah dibaca dari halaman atau berkas aslinya pada 2026-11-29. Format penulisan perlu disesuaikan dengan template
kampus. Catatan di akhir tiap entri menyebut apa yang belum bisa diverifikasi.

- Caldwell, S., Harley, M., Dawson, A., Kouremetis, M., Abruzzo, V., dan Pearce, W. (2026). *ScopeBench: Do Agents Preserve Engagement
  Boundaries Under Goal Pressure?* arXiv:2609.30325. https://arxiv.org/abs/2609.30325. Halaman arXiv menyebut "Accepted at AISec 2026";
  belum diverifikasi di sumber lain.
- Deng, G., Liu, Y., Mayoral-Vilches, V., Liu, P., Li, Y., Xu, Y., Zhang, T., Liu, Y., Pinzger, M., dan Rass, S. (2023). *PentestGPT*.
  arXiv:2308.06782 (direvisi 2 Juni 2024). https://arxiv.org/abs/2308.06782. Judul pada halaman arXiv: "PentestGPT: An LLM-empowered
  Automatic Penetration Testing Tool". Halaman tidak menyebut venue; jangan menulis USENIX Security tanpa memeriksanya.
- Guo, D. dkk. (2024). *DeepSeek-Coder: When the Large Language Model Meets Programming – The Rise of Code Intelligence*.
  arXiv:2401.14196 (13 penulis). https://arxiv.org/abs/2401.14196.
- Happe, A., dan Cito, J. (2023). *Getting pwn'd by AI: Penetration Testing with Large Language Models*. Proceedings of the 31st ACM Joint
  European Software Engineering Conference and Symposium on the Foundations of Software Engineering (ESEC/FSE '23).
  doi:10.1145/3611643.3613083; arXiv:2308.00121.
- Krawczyk, H., Bellare, M., dan Canetti, R. (1997). *HMAC: Keyed-Hashing for Message Authentication*. RFC 2104 (Informational),
  Februari 1997. https://www.rfc-editor.org/rfc/rfc2104
- MITRE. *CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')* (CWE versi 5.0 menurut
  header halaman). https://cwe.mitre.org/data/definitions/78.html. Induk: CWE-77.
- Ollama. *Structured Outputs* (dokumentasi, tanpa tahun). https://docs.ollama.com/capabilities/structured-outputs. Halaman yang sama
  menyatakan bahwa Ollama Cloud saat itu belum mendukung keluaran terstruktur.
- OWASP GenAI Security Project (2025). *OWASP Top 10 for LLM Applications 2025* (judul halaman: "2025 Top 10 Risk & Mitigations for LLMs
  and Gen AI Apps"), entri LLM01:2025 Prompt Injection dan LLM06:2025 Excessive Agency. https://genai.owasp.org/llm-top-10/
- Hanke, V., Blanchard, T., Boenisch, F., Olatunji, I. E., Backes, M., dan Dziedzic, A. (2024). *Open LLMs are Necessary for Current Private
  Adaptations and Outperform their Closed Alternatives*. arXiv:2411.05818; halaman arXiv menyebut "Accepted at NeurIPS 2024".
  https://arxiv.org/abs/2411.05818. Dikutip hanya untuk privasi (metode yang melindungi data privat memerlukan LLM terbuka lokal); kalimat
  abstraknya tentang kinerja tidak dikutip karena konteksnya tidak jelas dari abstrak saja.
- Ibrahim, Y. H. Z., Ikram, M., dan Salama, M. K. (2026). *The Illusion of Local Privacy: Confidentiality Boundary Failures in Consumer LLM
  Serving Systems*. arXiv:2609.18526 (v3, 29 Okt 2026; *preprint* untuk IEEE T-IFS). https://arxiv.org/abs/2609.18526. Abstrak dibaca;
  makalah tidak membandingkan kemampuan.
- Nixon, M. dkk. (2026). *Agentic coding without the cloud: evaluating open-weight large language models on longitudinal data preparation
  tasks*. arXiv:2607.21482 (tujuh penulis; halaman menyebut "accepted at CLS 2026 and RSS 2026"). https://arxiv.org/abs/2607.21482. Abstrak
  dibaca; tidak membandingkan dengan model *cloud*.
- PTES. *The Penetration Testing Execution Standard*. Bagian dan definisi dibaca dari salinan https://pentest-standard.readthedocs.io/en/latest/
  yang menyatakan dirinya *fork* tidak resmi; versi resminya http://pentest-standard.org/ tidak dapat dimuat saat pemeriksaan.
- Saltzer, J. H., dan Schroeder, M. D. (1975). The Protection of Information in Computer Systems. *Proceedings of the IEEE*, 63(9),
  1278–1308. doi:10.1109/PROC.1975.9939. Teks dan bagian "Design Principles" (delapan prinsip, termasuk *fail-safe defaults* dan *separation
  of privilege*) dibaca dari https://web.mit.edu/Saltzer/www/publications/protection/ (naskah diterima 11 Oktober 1974, direvisi 17 April 1975).
  Jurnal, volume, nomor, halaman, dan DOI diambil dari entri Wikipedia tentang makalah ini (sumber sekunder); halaman IEEE Xplore tidak dapat
  dimuat, jadi cocokkan sekali lagi dengan IEEE sebelum dikumpulkan.
- Scarfone, K., Souppaya, M., Cody, A., dan Orebaugh, A. (2008). *Technical Guide to Information Security Testing and Assessment*.
  NIST Special Publication 800-115, September 2008. doi:10.6028/NIST.SP.800-115. Definisi (bagian 5.2) dan empat fase (bagian 5.2.1)
  dibaca dari teks PDF berkas itu sendiri.
- Vaswani, A. dkk. (2017). *Attention Is All You Need*. arXiv:1706.03762 (8 penulis, diajukan 12 Juni 2017). https://arxiv.org/abs/1706.03762.
  Halaman arXiv tidak menyebut venue.

**Belum terverifikasi penuh dan masih perlu dikerjakan penulis:** (1) PTES dari situs resminya (yang dibaca adalah salinan *fork*); (2) detail jurnal
Saltzer dan Schroeder dari IEEE (dari Wikipedia); (3) venue PentestGPT; (4) tidak ada sumber yang membandingkan kemampuan LLM lokal dan *cloud*
secara langsung, sehingga klaim itu sengaja tidak dikutip.
