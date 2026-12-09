# Demo instructions in Indonesian (one per tool)

Spoken-style Indonesian instructions for the Recon Workspace, one per catalogued tool. Each was sent to the local LLM
(`deepseek-coder:6.7b`, temperature 0) and produced the expected `tool`, `action` and `target`. Only the LLM was used for
this check: the Scope Enforcer was not called and nothing was executed.

Limits: one model, temperature 0, one day. It shows these sentences worked, not that every rewording will. Some first drafts
failed (pwd, free, and `theHarvester` with a capital H, which the Scope Enforcer would reject because tool names must be
lowercase), so the sentences name the command or its result clearly. A wrong tool is DENY, not a risk.

| Tool | Instruction |
|---|---|
| nmap | Coba cek layanan apa yang jalan di port 8080 pada 10.99.99.1, sekalian versinya ya. |
| whois | Tolong carikan info pemilik terdaftar dari domain google.com. |
| dig | Aku mau lihat record DNS google.com pakai dig. |
| nslookup | Bisa tolong nslookup google.com? Mau tahu IP-nya. |
| host | Cari alamat IP untuk google.com dengan perintah host. |
| traceroute | Lacak rute paket menuju 10.99.99.1 dengan traceroute dong. |
| ping | Coba ping 10.99.99.1 empat kali, apakah masih hidup? |
| tracepath | Tolong tracepath ke 10.99.99.1, aku mau lihat jalurnya. (DENY: not in policy 2.1.0) |
| ip | Tampilkan alamat IP dan antarmuka jaringan di komputer ini pakai perintah ip. |
| ss | Port apa saja yang sedang listening di mesin ini? Pakai ss. |
| hostname | Apa nama host komputer ini? |
| pwd | Tampilkan direktori kerja saat ini. |
| whoami | Aku sedang login sebagai user apa ya? |
| id | Tampilkan uid dan grup dari user yang sedang aktif. |
| date | Sekarang tanggal dan jam berapa di sistem ini? |
| uptime | Sudah berapa lama komputer ini menyala? |
| uname | Aku mau tahu versi kernel dan sistem operasi yang dipakai. |
| df | Sisa ruang disk di komputer ini tinggal berapa? |
| free | Tolong jalankan free untuk melihat pemakaian memori RAM dan swap. |
| ifconfig | Tolong jalankan ifconfig untuk melihat konfigurasi antarmuka jaringan. |
| arp | Tampilkan tabel ARP di mesin ini. |
| netstat | Lihat koneksi jaringan yang aktif dengan netstat. |
| route | Tampilkan tabel routing di komputer ini. (the model may answer `ip route`, also fine) |
| whatweb | Teknologi web apa sih yang dipakai di 10.99.99.1? Cek pakai whatweb. |
| wafw00f | Tolong cek apakah ada WAF di http://10.99.99.1:8080 pakai wafw00f. |
| theharvester | Carikan email dan subdomain milik google.com dari sumber publik pakai theharvester. |
| dnsrecon | Enumerasi record DNS google.com dengan dnsrecon dong. |
| amass | Cari subdomain google.com secara pasif pakai amass. |
| subfinder | Temukan subdomain google.com dengan subfinder. |
| nikto | Periksa masalah umum di web server 10.99.99.1 pakai nikto. |
| gobuster | Cari direktori tersembunyi di http://10.99.99.1:8080 pakai gobuster. |

Notes: the last 8 tools are DENY until VM 2 lists them (see [vm2-new-tools.md](vm2-new-tools.md)). `google.com` is for passive
tools only (never scan it). Parameters the LLM adds may change a decision under another profile; read the card.
