# Forensics Q&A Challenge Template

Template TCP server siap-pakai untuk bikin challenge CTF kategori **forensic** (atau kategori apapun) yang berbasis tanya-jawab berurutan. Peserta connect via `nc`, jawab pertanyaan satu per satu, dan dapat FLAG kalau semua benar.

Cocok untuk: forensic Q&A (analisis pcap/disk/memory), trivia, miscellaneous challenge yang butuh validasi jawaban bertahap.

## Fitur

- **Threaded TCP server** stdlib Python (zero dependencies)
- **QnA terpisah** di `qna.json` — edit pertanyaan tanpa nyentuh kode
- **Rate limiter sliding-window per-IP** — mencegah brute-force script tanpa mengganggu peserta legit
- **Idle timeout opsional** — auto-close koneksi yang menganggur
- **Structured logging** — gampang di-grep untuk deteksi BF, tanpa bocorin jawaban
- **Schema validation** untuk `qna.json` di startup — error caught early
- **Container non-root** + `network_mode: host` (no port mapping overhead)
- **Config lewat `.env`** — flag asli tidak ke-commit ke repo

## Prasyarat

- Docker & Docker Compose v2 (`docker compose version` ≥ 2.x), atau
- Python 3.10+ (stdlib only, no pip install)

## Quick Start

```bash
# 1. Clone template
git clone <repo-url> my-challenge && cd my-challenge

# 2. Siapkan config
cp .env.example .env
# Edit .env, MINIMAL ganti CTF_FLAG ke flag asli kamu

# 3. Edit pertanyaan
nano qna.json   # ganti questions & answers

# 4. (Optional) Edit banner di server.py kalau mau

# 5. Build & jalankan
docker compose up -d --build

# 6. Test koneksi
nc localhost 3636

# 7. Tail log
docker compose logs -f
```

Stop: `docker compose down`.

## Struktur Project

```
.
├── Dockerfile           # image runtime (python:3.12-slim, non-root user)
├── docker-compose.yml   # orkestrasi: build, env_file, host network
├── server.py            # TCP server + rate limiter + logging
├── qna.json             # pertanyaan + jawaban (edit di sini)
├── .env.example         # template config (di-commit)
└── .env                 # config asli berisi flag (gitignored)
```

## Konfigurasi (`.env`)

| Var | Default | Wajib? | Keterangan |
|-----|---------|--------|------------|
| `CTF_FLAG` | — | ✅ | Flag yang dikirim saat solve. Server refuse start kalau kosong. |
| `CTF_HOST` | `0.0.0.0` | | Bind address di dalam container |
| `CTF_PORT` | `3636` | | Bind port. Compose otomatis publish `host:container` dengan nilai sama. |
| `CTF_QNA_FILE` | `qna.json` | | Path ke file pertanyaan |
| `CTF_TIMEOUT` | *(kosong)* | | Idle timeout per recv dalam detik. Kosong = no timeout. |
| `CTF_RATE_LIMIT` | `10` | | Max koneksi per IP dalam satu window |
| `CTF_RATE_WINDOW` | `60` | | Lebar window rate limiter (detik) |

## Format `qna.json`

Array of object. **Urutan dalam array = urutan pertanyaan ditampilkan ke peserta.** Semua field wajib, `num` harus unik.

```json
[
  {
    "num": 1,
    "question": "What's the victim's IP address?",
    "format": "xx.xx.xx.xx",
    "answer": "10.10.10.50"
  },
  {
    "num": 2,
    "question": "When did the breach start?",
    "format": "DD/MM/YYYY HH:MM:SS",
    "answer": "12/03/2026 16:52:39"
  }
]
```

| Field | Tipe | Keterangan |
|-------|------|------------|
| `num` | int | Nomor pertanyaan (ditampilkan ke peserta, harus unik) |
| `question` | string | Teks pertanyaan |
| `format` | string | Hint format jawaban (cosmetic, ditampilkan ke peserta) |
| `answer` | string | Jawaban benar. Matching case-insensitive setelah `strip()` |

Validasi schema jalan saat container start — kalau ada field hilang, tipe salah, atau `num` duplikat, server gagal start dengan pesan jelas (no silent failure di tengah event).

### Perilaku peserta

- Jawaban benar → lanjut ke soal berikutnya
- Jawaban salah → koneksi langsung di-close (peserta harus reconnect, kena rate limiter kalau spam)
- Ketik `exit` → keluar gracefully
- Idle terlalu lama (kalau `CTF_TIMEOUT` di-set) → koneksi di-close

## Logging & Deteksi Brute Force

Server log satu baris per event, format konsisten:

```
[2026-05-22 10:00:00.123] [10.0.0.1] CONNECT in_window=1
[2026-05-22 10:00:05.456] [10.0.0.1] WRONG q=3 total_wrong=1
[2026-05-22 10:00:05.500] [10.0.0.1] RATE_LIMITED in_window=10 hits=4
[2026-05-22 10:02:00.000] [10.0.0.2] SOLVED
```

Event yang dicatat: `CONNECT`, `WRONG`, `RATE_LIMITED`, `TIMEOUT`, `EXIT`, `DISCONNECT`, `SOLVED`.

**Isi jawaban tidak pernah di-log** — hanya nomor soal & counter, jadi log aman untuk di-share ke admin lain tanpa membocorkan answer key.

### Snippet untuk monitoring

```bash
# Top IP berdasarkan jumlah jawaban salah
docker compose logs challenge | grep WRONG | awk '{print $3}' | sort | uniq -c | sort -rn | head

# IP yang paling sering kena rate limit (BF agresif)
docker compose logs challenge | grep RATE_LIMITED | awk '{print $3}' | sort | uniq -c | sort -rn | head

# Audit semua aktivitas dari satu IP
docker compose logs challenge | grep '\[10.0.0.1\]'

# Berapa peserta yang sudah solve
docker compose logs challenge | grep SOLVED | awk '{print $3}' | sort -u | wc -l
```

### Tuning rate limiter

Default `10 conn / 60s` cukup longgar untuk peserta legit yang salah beberapa kali tapi langsung throttle script BF.

- Pertanyaan banyak / format ambigu → naikkan `CTF_RATE_LIMIT` (mis. `20`)
- Challenge sangat pendek / butuh proteksi ketat → turunkan (`CTF_RATE_LIMIT=5`)
- Mau cooldown lebih lama setelah burst → naikkan `CTF_RATE_WINDOW`

## Run Tanpa Docker

```bash
export CTF_HOST=0.0.0.0
export CTF_PORT=3636
export CTF_FLAG="PorosCTF{test_flag}"
python3 server.py
```

Atau pakai `.env` dengan `set -a; source .env; set +a; python3 server.py`.

## Customization

- **Banner**: edit konstanta `BANNER` di `server.py`
- **Pesan wrong/correct**: edit string di `Handler.handle()`
- **Validasi jawaban lebih longgar** (mis. allow trailing punctuation): tweak pembandingan di `if answer.lower() != q["answer"].lower():`
- **Logging tujuan**: secara default ke stdout, redirect via `docker compose logs` atau mount volume + redirect

## Security Notes

- Container jalan sebagai user `ctf` (non-root) — mitigasi kalau ada RCE bug di Python stdlib.
- Pakai bridge networking default + port mapping (`${CTF_PORT}:${CTF_PORT}`), bukan host mode. Trade off vs host mode: ada Docker proxy overhead (negligible), tapi container ter-isolasi dan port muncul di `docker ps`.
- **Jangan commit `.env`** — sudah di `.gitignore`. Flag asli hanya di `.env` lokal.

## Troubleshooting

| Gejala | Kemungkinan & Solusi |
|--------|----------------------|
| `[!] CTF_FLAG env var is required` | `.env` belum di-buat atau `CTF_FLAG` kosong. `cp .env.example .env` dan isi. |
| `Address already in use` saat start | Port `CTF_PORT` sudah dipakai proses lain. Ganti port di `.env` atau matikan proses yang konflik. |
| `pull access denied for ...` warning | Sudah fixed di compose terbaru (tidak ada `image:` directive). Update template. |
| `NanoCPUs can not be set` | Kernel host tidak support CFS scheduler (umum di WSL2). Pastikan compose tidak ada `deploy.resources` (sudah dihapus di template). |
| Peserta complain "ke-disconnect terus" | Cek rate limiter — mungkin terlalu ketat. Naikkan `CTF_RATE_LIMIT`. |

## Lisensi

Bebas dipakai & dimodifikasi untuk event CTF, kelas, workshop, dll. Atribusi opsional.
