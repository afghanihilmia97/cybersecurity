"""Security advisor combining deterministic playbooks with optional LLM enrichment."""
import json
import logging
import os

import requests

log = logging.getLogger("ai_assistant")

REMEDIATION_TEMPLATES: dict[str, dict] = {
    "Missing Strict-Transport-Security": {
        "risk_summary": "Pengunjung pertama kali bisa diarahkan ke HTTP polos sebelum dialihkan ke HTTPS (serangan SSL stripping).",
        "steps": [
            "Pastikan seluruh subdomain dan endpoint sudah mendukung HTTPS dengan sertifikat valid.",
            "Tambahkan header Strict-Transport-Security pada reverse proxy atau web server.",
            "Uji ulang dengan curl -I https://<domain> lalu jalankan verifikasi di dashboard.",
        ],
        "config_snippet": (
            "# Nginx\n"
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n\n'
            "# Apache\n"
            'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"'
        ),
    },
    "Missing Content-Security-Policy": {
        "risk_summary": "Jika terjadi XSS atau injeksi skrip pihak ketiga, browser akan mengeksekusi skrip berbahaya tanpa pembatasan.",
        "steps": [
            "Mulai dengan Content-Security-Policy-Report-Only untuk mencatat domain aset yang dipakai.",
            "Terapkan kebijakan Content-Security-Policy yang membatasi script-src dan object-src.",
            "Hindari unsafe-inline jika memungkinkan, lalu pindai ulang di dashboard.",
        ],
        "config_snippet": (
            "# Nginx\n"
            "add_header Content-Security-Policy \"default-src 'self'; img-src 'self' data: https:; "
            "style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'self'\" always;"
        ),
    },
    "Clickjacking protection missing": {
        "risk_summary": "Halaman bisa disematkan di dalam iframe situs lain untuk menipu pengguna agar mengklik tombol tanpa sadar.",
        "steps": [
            "Tambahkan header X-Frame-Options: DENY atau SAMEORIGIN sesuai kebutuhan embed.",
            "Sertakan frame-ancestors 'self' pada Content-Security-Policy untuk browser modern.",
        ],
        "config_snippet": (
            "# Nginx\n"
            'add_header X-Frame-Options "SAMEORIGIN" always;\n'
            'add_header Content-Security-Policy "frame-ancestors \'self\'" always;'
        ),
    },
    "Missing X-Content-Type-Options": {
        "risk_summary": "Browser dapat menebak tipe MIME secara keliru dan mengeksekusi berkas unggahan sebagai skrip.",
        "steps": ["Tambahkan header X-Content-Type-Options: nosniff pada semua respons server."],
        "config_snippet": '# Nginx\nadd_header X-Content-Type-Options "nosniff" always;',
    },
    "Missing Referrer-Policy": {
        "risk_summary": "URL lengkap beserta parameter token/query bisa bocor ke situs eksternal melalui header Referer.",
        "steps": ["Setel Referrer-Policy ke strict-origin-when-cross-origin di web server."],
        "config_snippet": '# Nginx\nadd_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    },
    "Missing Permissions-Policy": {
        "risk_summary": "Fitur sensitif browser seperti kamera, mikrofon, dan geolokasi tidak dibatasi secara eksplisit.",
        "steps": ["Tambahkan header Permissions-Policy untuk menonaktifkan API browser yang tidak digunakan."],
        "config_snippet": '# Nginx\nadd_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
    },
    "Exposed .env file": {
        "risk_summary": "Berkas .env yang dapat diakses publik sering berisi kredensial database, API key, dan rahasia aplikasi.",
        "steps": [
            "SEGERA blokir akses ke semua dotfile (/.env, /.git) di konfigurasi web server.",
            "Rotasi seluruh password database, API key, dan secret key yang pernah tersimpan di .env.",
            "Pindahkan .env keluar dari document root publik jika memungkinkan.",
        ],
        "config_snippet": "# Nginx\nlocation ~ /\\. {\n    deny all;\n    return 404;\n}",
    },
    "Exposed .git repository metadata": {
        "risk_summary": "Direktori .git yang terbuka memungkinkan pihak luar mengunduh kode sumber dan riwayat commit.",
        "steps": [
            "Blokir akses ke /.git pada web server dan hapus folder .git dari direktori publik.",
            "Periksa riwayat commit apakah pernah menyimpan kredensial, lalu rotasi bila perlu.",
        ],
        "config_snippet": "# Nginx\nlocation ~ /\\.git {\n    deny all;\n    return 404;\n}",
    },
    "SPF record missing": {
        "risk_summary": "Domain pengirim email tanpa SPF mudah dipalsukan untuk phishing mengatasnamakan domain Anda.",
        "steps": [
            "Identifikasi layanan pengirim email resmi (Google Workspace, Microsoft 365, SMTP server).",
            "Tambahkan TXT record SPF pada panel DNS registrar Anda.",
        ],
        "config_snippet": 'TXT @ "v=spf1 include:_spf.google.com ~all"',
    },
    "DMARC record missing": {
        "risk_summary": "Server email penerima tidak memiliki kebijakan untuk menolak atau mengkarantina email palsu dari domain Anda.",
        "steps": [
            "Pastikan SPF dan DKIM sudah aktif terlebih dahulu.",
            "Tambahkan TXT record _dmarc dengan kebijakan bertahap (p=quarantine lalu p=reject).",
        ],
        "config_snippet": 'TXT _dmarc "v=DMARC1; p=quarantine; rua=mailto:security@domain-anda.com"',
    },
}


def _call_optional_llm(
    prompt: str,
    *,
    api_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
) -> str | None:
    key = (api_key or os.getenv("AI_SECURITY_LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip()
    if not key:
        return None
    base = (
        api_url
        or os.getenv("AI_SECURITY_LLM_API_URL")
        or "https://api.openai.com/v1/chat/completions"
    ).strip()
    chosen_model = (model or os.getenv("AI_SECURITY_LLM_MODEL") or "gpt-4o-mini").strip()
    try:
        resp = requests.post(
            base,
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            json={
                "model": chosen_model,
                "temperature": 0.2,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "Kamu adalah analis keamanan siber defensif. Jawab ringkas, akurat, "
                            "praktis dalam Bahasa Indonesia, tanpa mengarang data."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
            },
            timeout=18,
        )
        if not resp.ok:
            return None
        data = resp.json()
        return data["choices"][0]["message"]["content"].strip()
    except Exception as exc:
        log.warning("Optional LLM call failed, falling back to local engine: %s", exc)
        return None


def draft_remediation(finding: dict, domain: str, llm_cfg: dict | None = None) -> dict:
    title = finding.get("title") or "Temuan Keamanan"
    template = REMEDIATION_TEMPLATES.get(title)
    if template:
        risk_summary = template["risk_summary"]
        steps = list(template["steps"])
        snippet = template["config_snippet"].replace("<domain>", domain)
    else:
        risk_summary = finding.get("description") or "Konfigurasi keamanan perlu diperbaiki."
        steps = [
            finding.get("recommendation") or "Terapkan konfigurasi perbaikan pada server produksi.",
            f"Uji ulang {domain} setelah perubahan diterapkan.",
            "Klik Verifikasi pada rencana perbaikan untuk memastikan temuan sudah hilang.",
        ]
        snippet = f"# Rekomendasi untuk {domain}\n# {finding.get('recommendation') or title}"

    change_plan = (
        f"Target: {domain} | Temuan: {title} ({finding.get('severity')})\n"
        f"Risiko: {risk_summary}\n"
        "Langkah:\n"
        + "\n".join(f"{idx}. {step}" for idx, step in enumerate(steps, 1))
        + f"\n\nContoh Konfigurasi:\n{snippet}"
    )

    source = "rule-engine"
    if llm_cfg:
        llm_text = _call_optional_llm(
            f"Buatkan rencana perbaikan singkat dan snippet konfigurasi untuk temuan berikut:\n"
            f"Domain: {domain}\nTemuan: {title}\nSeverity: {finding.get('severity')}\n"
            f"Deskripsi: {finding.get('description')}\nRekomendasi awal: {finding.get('recommendation')}\n"
            f"Bukti: {finding.get('evidence') or '-'}",
            api_url=llm_cfg.get("llm_api_url"),
            api_key=llm_cfg.get("llm_api_key"),
            model=llm_cfg.get("llm_model"),
        )
        if llm_text:
            change_plan = llm_text
            source = "llm"

    return {
        "domain": domain,
        "finding_title": title,
        "risk_summary": risk_summary,
        "steps": steps,
        "config_snippet": snippet,
        "change_plan": change_plan,
        "source": source,
    }


def explain_alert(alert: dict, llm_cfg: dict | None = None) -> dict:
    title = (alert.get("title") or "").lower()
    message = alert.get("message") or ""
    if "router mac" in title or "impersonating" in title:
        plain = "Alamat MAC router berubah atau ditiru perangkat lain. Ini indikasi kuat serangan ARP spoofing / Man-in-the-Middle."
        impact = "Lalu lintas jaringan lokal berpotensi disadap atau dialihkan oleh perangkat penyerang."
        actions = [
            "Putuskan koneksi Wi-Fi/LAN sementara jika tidak sedang mengganti router.",
            "Periksa daftar perangkat di tab Perangkat untuk mencari IP yang mencurigakan.",
            "Restart router dan ganti password admin serta WPA2/WPA3 Wi-Fi.",
        ]
    elif "dns" in title:
        plain = "Server DNS atau catatan DNS domain mengalami perubahan mendadak."
        impact = "Perubahan DNS yang tidak sah dapat mengarahkan pengunjung atau PC Anda ke situs palsu (phishing)."
        actions = [
            "Verifikasi apakah perubahan dilakukan oleh Anda atau penyedia internet.",
            "Jika terjadi di domain website, segera cek panel DNS registrar dan aktifkan 2FA.",
            "Jika terjadi di jaringan lokal, atur DNS statis terpercaya (mis. 1.1.1.1 atau 9.9.9.9).",
        ]
    elif "insecure wi-fi" in title or "outdated wi-fi" in title:
        plain = "Jaringan Wi-Fi yang terhubung tidak terenkripsi atau memakai protokol lama yang mudah dibobol."
        impact = "Perangkat di sekitar dapat membaca lalu lintas yang tidak menggunakan HTTPS."
        actions = [
            "Hindari akses akun sensitif tanpa VPN di jaringan ini.",
            "Jika ini Wi-Fi pribadi, ubah keamanan router ke WPA2-AES (CCMP) atau WPA3.",
        ]
    elif "new device" in title:
        plain = "Perangkat baru terdeteksi bergabung ke jaringan lokal setelah baseline awal dicatat."
        impact = "Bisa berupa perangkat tamu/baru milik Anda, atau pihak luar yang mengetahui password Wi-Fi."
        actions = [
            "Cocokkan vendor dan tipe perangkat di menu Perangkat.",
            "Jika dikenal, klik Tandai Dikenal dan beri nama. Jika asing, ganti password Wi-Fi router.",
        ]
    elif "risky open port" in title:
        plain = "Audit port menemukan layanan berisiko tinggi terbuka pada perangkat di jaringan lokal."
        impact = "Layanan seperti Telnet, FTP, Redis, atau VNC tanpa enkripsi rawan diambil alih dari jaringan lokal."
        actions = [
            "Nonaktifkan layanan yang tidak dipakai di perangkat tersebut.",
            "Batasi akses hanya ke localhost atau aktifkan firewall dan autentikasi kuat.",
        ]
    elif "content changed" in title:
        plain = "Struktur konten halaman utama website berubah dibandingkan pemindaian sebelumnya."
        impact = "Normal jika Anda baru memperbarui website; waspadai jika tidak ada deploy karena bisa berupa defacement."
        actions = [
            "Buka website dan periksa apakah ada teks, skrip, atau tautan asing.",
            "Jika tidak sah, cek log akses server dan pulihkan dari backup bersih.",
        ]
    else:
        plain = f"Peringatan tingkat {alert.get('severity')} terdeteksi: {alert.get('title')}."
        impact = message or "Perlu ditinjau untuk memastikan tidak ada perubahan konfigurasi yang tidak sah."
        actions = [
            "Periksa detail pesan peringatan dan waktu kejadiannya.",
            "Tandai selesai setelah dipastikan aman atau setelah perbaikan diterapkan.",
        ]

    source = "rule-engine"
    if llm_cfg:
        llm_text = _call_optional_llm(
            f"Jelaskan peringatan keamanan berikut secara awam (maks 3 kalimat) dan berikan 3 langkah cepat:\n"
            f"Judul: {alert.get('title')}\nSeverity: {alert.get('severity')}\nPesan: {message}",
            api_url=llm_cfg.get("llm_api_url"),
            api_key=llm_cfg.get("llm_api_key"),
            model=llm_cfg.get("llm_model"),
        )
        if llm_text:
            plain = llm_text
            source = "llm"

    return {
        "alert_id": alert.get("id"),
        "plain_summary": plain,
        "impact": impact,
        "immediate_actions": actions,
        "source": source,
    }


def analyze_security_posture(
    overview: dict,
    devices: list[dict],
    websites: list[dict],
    alerts: list[dict],
    llm_cfg: dict | None = None,
) -> dict:
    anomalies: list[str] = []
    priorities: list[str] = []

    open_high = [a for a in alerts if a.get("acknowledged") == 0 and a.get("severity") == "High"]
    untrusted_online = [
        d for d in devices
        if d.get("status") != "DEVICE OFFLINE" and not d.get("trusted")
    ]
    ip_changed_devices = [d for d in devices if d.get("status") == "DEVICE IP CHANGED"]
    risky_port_devices = []
    for dev in devices:
        raw_ports = dev.get("open_ports")
        if not raw_ports:
            continue
        ports = json.loads(raw_ports) if isinstance(raw_ports, str) else raw_ports
        risky = [p for p in ports if p.get("risk") in {"High", "Medium"}]
        if risky:
            risky_port_devices.append((dev, risky))

    if open_high:
        priorities.append(f"Tangani segera {len(open_high)} peringatan severity High yang masih terbuka.")
    if overview.get("websites_down", 0) > 0:
        priorities.append(f"Periksa {overview['websites_down']} website yang berstatus DOWN.")
    if risky_port_devices:
        anomalies.append(
            f"{len(risky_port_devices)} perangkat lokal memiliki port layanan berisiko terbuka (mis. Telnet/SMB/RDP/DB)."
        )
        priorities.append("Tinjau port terbuka pada perangkat LAN dan matikan layanan yang tidak diperlukan.")
    if untrusted_online:
        anomalies.append(f"{len(untrusted_online)} perangkat aktif saat ini belum ditandai sebagai perangkat dikenal.")
        priorities.append("Verifikasi perangkat belum dikenal di menu Perangkat dan tandai perangkat milik Anda.")
    if ip_changed_devices:
        anomalies.append(f"{len(ip_changed_devices)} perangkat terdeteksi baru saja berpindah alamat IP.")
    if overview.get("agent_status") == "STALE":
        anomalies.append("Agent pemantau belum melapor lebih dari 2 menit; data jaringan mungkin tidak mutakhir.")
    if overview.get("average_security_score") is not None and overview["average_security_score"] < 80:
        priorities.append(
            f"Rata-rata skor keamanan website {overview['average_security_score']}/100; "
            "gunakan auto-draft perbaikan untuk menutup header dan konfigurasi yang kurang."
        )

    if not priorities:
        priorities.append("Postur keamanan lokal dan website dalam kondisi baik. Lanjutkan pemantauan berkala.")

    summary = (
        f"Terpantau {overview.get('online_devices', 0)} perangkat aktif dari {overview.get('total_devices', 0)} total, "
        f"{overview.get('websites_online', 0)}/{overview.get('total_websites', 0)} website online, "
        f"dan {overview.get('open_alerts', 0)} peringatan belum ditinjau."
    )

    source = "rule-engine"
    if llm_cfg:
        llm_text = _call_optional_llm(
            f"Buat ringkasan eksekutif 2-3 kalimat untuk kondisi keamanan berikut:\n{summary}\n"
            f"Anomali: {anomalies}\nPrioritas: {priorities}",
            api_url=llm_cfg.get("llm_api_url"),
            api_key=llm_cfg.get("llm_api_key"),
            model=llm_cfg.get("llm_model"),
        )
        if llm_text:
            summary = llm_text
            source = "llm"

    return {
        "summary": summary,
        "anomalies": anomalies,
        "priorities": priorities,
        "source": source,
    }


def chat_security_analyst(
    question: str,
    *,
    overview: dict,
    devices: list[dict],
    websites: list[dict],
    findings: list[dict],
    alerts: list[dict],
    llm_cfg: dict | None = None,
) -> dict:
    """Answer user security questions grounded strictly in live SQLite SOC data."""
    q = question.strip()
    lower = q.lower()

    open_alerts = [a for a in alerts if a.get("acknowledged") == 0]
    high_alerts = [a for a in open_alerts if a.get("severity") == "High"]
    untrusted = [d for d in devices if not d.get("trusted")]
    blocked = [d for d in devices if d.get("blocked")]
    high_findings = [f for f in findings if f.get("severity") == "High"]
    med_findings = [f for f in findings if f.get("severity") == "Medium"]

    context_blob = (
        f"Overview: {overview.get('online_devices', 0)}/{overview.get('total_devices', 0)} perangkat online, "
        f"{len(untrusted)} belum dikenal, {len(blocked)} diblokir, "
        f"{overview.get('websites_online', 0)}/{overview.get('total_websites', 0)} website online "
        f"(skor rata-rata {overview.get('average_security_score') or '-'}/100), "
        f"{len(open_alerts)} alert terbuka ({len(high_alerts)} High).\n"
        f"Website: {[{'domain': w['domain'], 'status': w['status'], 'score': w.get('security_score'), 'vulns': w.get('vulnerability_count')} for w in websites[:10]]}\n"
        f"Temuan utama: {[f['title'] + ' (' + f['severity'] + ')' for f in (high_findings + med_findings)[:10]]}\n"
        f"Alert terbuka: {[a['title'] + ' (' + a['severity'] + ')' for a in open_alerts[:8]]}"
    )

    if llm_cfg:
        llm_answer = _call_optional_llm(
            f"Data SOC lokal nyata saat ini:\n{context_blob}\n\nPertanyaan pengguna: {q}\n"
            "Jawab padat, akurat hanya berdasarkan data di atas dalam Bahasa Indonesia.",
            api_url=llm_cfg.get("llm_api_url"),
            api_key=llm_cfg.get("llm_api_key"),
            model=llm_cfg.get("llm_model"),
        )
        if llm_answer:
            return {"answer": llm_answer, "source": "llm"}

    # Deterministic local analyst grounded in actual DB rows
    if any(k in lower for k in ("developer", "email", "laporan", "tim", "kirim")):
        top = (high_findings + med_findings)[:5]
        bullets = "\n".join(
            f"- [{f['severity']}] {f['title']}: {f['recommendation']}" for f in top
        ) or "- Tidak ada temuan website terbuka saat ini."
        answer = (
            "Draf Ringkasan untuk Tim Developer:\n"
            f"Saat ini terpantau {len(websites)} website (rata-rata skor "
            f"{overview.get('average_security_score') or '-'}/100) dengan "
            f"{len(high_findings)} temuan High dan {len(med_findings)} temuan Medium.\n"
            f"Prioritas perbaikan:\n{bullets}\n"
            "Gunakan fitur Perbaikan Otomatis (.htaccess / Nginx / WordPress Plugin) di dashboard untuk menutup header keamanan sekaligus."
        )
    elif any(k in lower for k in ("skor", "website", "web", "domain", "rendah", "turun")):
        if not websites:
            answer = "Belum ada website yang ditambahkan. Tambahkan domain di menu Website & Temuan lalu klik Pindai Sekarang."
        else:
            lowest = sorted(websites, key=lambda w: w.get("security_score") if w.get("security_score") is not None else 999)[0]
            top_titles = [f["title"] for f in findings if f.get("website_id") == lowest["id"]][:5]
            answer = (
                f"Website dengan skor terendah saat ini adalah {lowest['domain']} "
                f"(skor {lowest.get('security_score') if lowest.get('security_score') is not None else '-'}/100, "
                f"{lowest.get('vulnerability_count', 0)} temuan).\n"
                + (
                    "Penyebab utamanya: " + ", ".join(top_titles) + ".\n"
                    if top_titles
                    else ""
                )
                + "Buka menu Website & Temuan lalu pakai panel Perbaikan Otomatis untuk memasang header & hardening sekaligus."
            )
    elif any(k in lower for k in ("perangkat", "wifi", "device", "asing", "berisiko", "port")):
        risky_devs = [
            d for d in devices
            if any(p.get("risk") == "High" for p in (d.get("open_ports") or []))
        ]
        answer = (
            f"Total {len(devices)} perangkat tercatat ({overview.get('online_devices', 0)} aktif), "
            f"{len(untrusted)} belum dikenal, {len(blocked)} berstatus BLOCKED, dan "
            f"{len(risky_devs)} memiliki port berisiko tinggi terbuka.\n"
            + (
                "Perangkat dengan port berisiko: "
                + ", ".join(d.get("custom_name") or d.get("hostname") or d.get("ip") or d["mac"] for d in risky_devs[:5])
                + "."
                if risky_devs
                else "Tinjau perangkat belum dikenal di tab Perangkat lalu tandai milik Anda sebagai Trusted."
            )
        )
    else:
        top_alert_titles = ", ".join(a["title"] for a in open_alerts[:4]) or "tidak ada"
        answer = (
            f"Ringkasan SOC saat ini: {overview.get('online_devices', 0)}/{overview.get('total_devices', 0)} perangkat aktif, "
            f"{overview.get('websites_online', 0)}/{overview.get('total_websites', 0)} website online "
            f"(skor rata-rata {overview.get('average_security_score') or '-'}/100), dan "
            f"{len(open_alerts)} peringatan terbuka ({len(high_alerts)} High: {top_alert_titles}). "
            "Anda bisa menanyakan detail tentang skor website, perangkat berisiko, atau meminta draf laporan untuk tim developer."
        )

    return {"answer": answer, "source": "rule-engine"}
