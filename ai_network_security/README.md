# AI Network Security

Aplikasi pemantauan jaringan lokal (Wi-Fi maupun kabel LAN) dan pemeriksa keamanan website pasif untuk Windows, berbasis FastAPI, SQLite (WAL), dan React.

## Cara Menjalankan

1. Masuk ke folder `ai_network_security` (atau langsung jalankan `start.bat` dari root).
2. Klik dua kali `start.bat`.
   - Paket Python hanya diinstal bila belum lengkap (tidak mengulang `pip install` setiap kali dijalankan).
   - Menjalankan API lokal (`127.0.0.1:8000`), dashboard (`127.0.0.1:5173`), dan agent pemantau setiap 30 detik.
3. Untuk menghentikan seluruh proses lokal, jalankan `stop.bat`.

## Fitur yang Aktif

- **Pemantauan Wi-Fi, Ethernet & Status Agent**: Mendeteksi adaptor dengan rute default aktif (mengabaikan adaptor virtual VPN/WSL/Hyper-V), membaca SSID, BSSID, enkripsi/cipher, sinyal, IP lokal, subnet, gateway, MAC gateway, dan DNS. Dashboard menampilkan indikator status agent (`ONLINE` / `STALE` / `OFFLINE`) dan tombol **Pindai Jaringan Sekarang**.
- **Deteksi Ancaman Jaringan Lokal & Audit Port**:
  - Peringatan saat **perangkat baru** bergabung setelah baseline awal tercatat.
  - Peringatan saat **MAC address router berubah** atau ada IP lain yang memakai MAC router (indikasi ARP spoofing / MITM).
  - Peringatan saat terhubung ke **Wi-Fi tanpa enkripsi (Open/WEP)** atau enkripsi lama (WPA/TKIP), serta perubahan BSSID pada SSID yang dikenal.
  - Peringatan saat **gateway atau DNS berubah**.
  - **Audit Port Perangkat LAN & Host Lokal**: Pemindaian TCP ringan untuk port berisiko (Telnet, FTP, SMB, RDP, VNC, Redis, MySQL, PostgreSQL) per perangkat atau otomatis saat siklus agent, serta pemantauan port `LISTEN` pada PC lokal sendiri.
- **Inventaris Perangkat**: Resolusi ARP setelah ping sweep, database vendor OUI offline yang diperluas (150+ prefix), deteksi MAC acak (private MAC), pemberian nama khusus, status `trusted` yang persisten, rekonsiliasi perangkat offline otomatis, dan riwayat perubahan IP.
- **Pemeriksa Website Pasif & Tren Riwayat**:
  - Memeriksa status HTTP (403/401 tetap dikenali hidup), masa berlaku sertifikat TLS & versi protokol, pengalihan HTTP ke HTTPS, header keamanan (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), kebocoran versi server, atribut cookie (`Secure`, `HttpOnly`, `SameSite`), paparan file sensitif (`/.env`, `/.git/HEAD`), serta perubahan konten halaman.
  - **Baseline DNS & Catatan Email**: Memantau catatan `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA`, `_dmarc` (SPF/DMARC) dan memicu peringatan `High` bila catatan DNS inti berubah mendadak.
  - **Riwayat Skor & Uptime**: Menyimpan riwayat pemindaian website untuk menampilkan grafik batang skor keamanan dan persentase uptime.
- **Analisis Postur & Draf Perbaikan (Playbook Lokal + LLM Opsional)**:
  - Ringkasan eksekutif postur keamanan dan deteksi anomali di halaman Ringkasan.
  - Pembuatan draf rencana perbaikan otomatis lengkap dengan contoh konfigurasi Nginx/Apache/DNS dari setiap temuan website.
  - Penjelasan risiko berbahasa awam dan langkah cepat pada setiap peringatan.
  - Bekerja 100% offline dengan mesin playbook lokal, atau dapat ditingkatkan ke endpoint LLM yang kompatibel OpenAI melalui menu *Laporan & Pengaturan*.
- **Notifikasi Multi-Kanal, Auto-Start & Laporan**:
  - Konfigurasi langsung dari UI untuk notifikasi desktop Windows, Telegram Bot, Webhook (Discord/Slack), batas severity minimum, interval scan, dan tombol **Kirim Notifikasi Tes**.
  - Pengaturan auto-start Windows Task Scheduler (`AINetworkSecurityAgent`) langsung dari dashboard.
  - Ekspor laporan JSON, CSV, dan PDF untuk perangkat, website, dan peringatan, plus backup & pembersihan retensi SQLite.
- **Keamanan API Lokal**: Dilindungi `TrustedHostMiddleware` dari serangan DNS rebinding, dan mendukung autentikasi kunci via variabel lingkungan `AI_SECURITY_API_KEY`.

## Menjalankan Tes

```powershell
cd ai_network_security
python -m pytest -q
```

## Batasan Keamanan

- Hanya boleh digunakan pada jaringan dan domain milik sendiri atau yang memiliki izin eksplisit pemilik/administrator.
- Seluruh pemeriksaan website bersifat pasif (permintaan HTTP standar, jabat tangan TLS, dan kueri DNS publik); tidak ada eksploitasi, brute-force, atau pemblokiran aktif.
