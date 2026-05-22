# CTF Q&A Challenge Template

Template TCP server siap-pakai untuk membuat challenge CTF berbasis tanya-jawab berurutan. Peserta connect via `nc`, jawab pertanyaan satu per satu, dan dapat FLAG kalau semua benar.

Cocok untuk: forensic Q&A (analisis pcap/disk/memory), trivia, miscellaneous, atau kategori apapun yang butuh validasi jawaban bertahap.

## Fitur

- Threaded TCP server berbasis stdlib Python — **zero dependencies**
- Pertanyaan & jawaban di file JSON terpisah — edit tanpa nyentuh kode
- Rate limiter sliding-window per-IP untuk mencegah brute-force
- Idle timeout opsional per koneksi
- Structured logging — gampang di-grep untuk monitoring, tanpa membocorkan jawaban
- Schema validation untuk file QnA di startup
- Container non-root, konfigurasi lewat `.env`

## Prasyarat

- Docker & Docker Compose v2, atau
- Python 3.10+ (stdlib only)

## Quick Start

```bash
# 1. Clone template
git clone <repo-url> my-challenge && cd my-challenge

# 2. Siapkan config
cp .env.example .env
# Edit .env, minimal isi CTF_FLAG dengan flag asli kamu

# 3. Edit pertanyaan
nano qna.json

# 4. (Opsional) edit banner di server.py

# 5. Jalankan
docker compose up -d --build

# 6. Test
nc localhost 3636

# 7. Lihat log
docker compose logs -f
```

Stop: `docker compose down`.

## Struktur Project

```
.
├── Dockerfile           # image runtime (python:3.12-slim, non-root)
├── docker-compose.yml   # orkestrasi: build, env_file, port mapping
├── server.py            # TCP server + rate limiter + logging
├── qna.json             # daftar pertanyaan + jawaban
├── .env.example         # template konfigurasi (di-commit)
└── .env                 # konfigurasi aktif berisi flag (gitignored)
```

## Konfigurasi (`.env`)

| Var | Default | Wajib | Keterangan |
|-----|---------|-------|------------|
| `CTF_FLAG` | — | ✅ | Flag yang dikirim saat peserta menyelesaikan semua soal |
| `CTF_HOST` | `0.0.0.0` | | Bind address di dalam container |
| `CTF_PORT` | `3636` | | Bind port (sama untuk host & container) |
| `CTF_QNA_FILE` | `qna.json` | | Path ke file pertanyaan |
| `CTF_TIMEOUT` | *(kosong)* | | Idle timeout per recv dalam detik. Kosong = no timeout. |
| `CTF_RATE_LIMIT` | `10` | | Max koneksi per IP dalam satu window |
| `CTF_RATE_WINDOW` | `60` | | Lebar window rate limiter (detik) |

## Format `qna.json`

Array of object. **Urutan dalam array = urutan pertanyaan ditampilkan.** Semua field wajib, `num` harus unik.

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
| `format` | string | Hint format jawaban (cosmetic) |
| `answer` | string | Jawaban benar. Matching case-insensitive setelah `strip()` |

Validasi schema jalan saat container start — kalau ada field hilang, tipe salah, atau `num` duplikat, server gagal start dengan pesan jelas.

### Perilaku saat sesi berjalan

- Jawaban benar → lanjut ke soal berikutnya
- Jawaban salah → koneksi ditutup; peserta harus reconnect (kena rate limiter kalau spam)
- Ketik `exit` → keluar gracefully
- Idle melewati `CTF_TIMEOUT` (kalau di-set) → koneksi ditutup

## Logging & Monitoring

Server log satu baris per event dengan format konsisten:

```
[2026-05-22 10:00:00.123] [10.0.0.1] CONNECT in_window=1
[2026-05-22 10:00:05.456] [10.0.0.1] WRONG q=3 total_wrong=1
[2026-05-22 10:00:05.500] [10.0.0.1] RATE_LIMITED in_window=10 hits=4
[2026-05-22 10:02:00.000] [10.0.0.2] SOLVED
```

Event yang dicatat: `CONNECT`, `WRONG`, `RATE_LIMITED`, `TIMEOUT`, `EXIT`, `DISCONNECT`, `SOLVED`.

**Isi jawaban tidak pernah di-log** — hanya nomor soal & counter. Log aman dibagi ke admin lain tanpa membocorkan answer key.

### Snippet monitoring

```bash
# Top IP berdasarkan jumlah jawaban salah
docker compose logs challenge | grep WRONG | awk '{print $3}' | sort | uniq -c | sort -rn | head

# IP yang paling sering kena rate limit
docker compose logs challenge | grep RATE_LIMITED | awk '{print $3}' | sort | uniq -c | sort -rn | head

# Audit semua aktivitas dari satu IP
docker compose logs challenge | grep '\[10.0.0.1\]'

# Jumlah peserta yang sudah solve
docker compose logs challenge | grep SOLVED | awk '{print $3}' | sort -u | wc -l
```

### Tuning rate limiter

Default `10 conn / 60s` cukup longgar untuk peserta legit yang salah beberapa kali tapi langsung throttle script brute-force.

- Pertanyaan banyak / format ambigu → naikkan `CTF_RATE_LIMIT`
- Challenge pendek / butuh proteksi ketat → turunkan
- Mau cooldown lebih lama setelah burst → naikkan `CTF_RATE_WINDOW`

## Run Tanpa Docker

```bash
export CTF_HOST=0.0.0.0
export CTF_PORT=3636
export CTF_FLAG="PorosCTF{test_flag}"
python3 server.py
```

Atau lewat `.env`:

```bash
set -a && source .env && set +a
python3 server.py
```

## Customization

- **Banner**: edit konstanta `BANNER` di `server.py`
- **Pesan correct/wrong**: edit string di `Handler.handle()`
- **Validasi jawaban lebih longgar** (mis. allow alternatif): tweak pembandingan di blok `if answer.lower() != q["answer"].lower():`

## Catatan Keamanan

- Container jalan sebagai user `ctf` (non-root)
- File `.env` (berisi flag asli) di-gitignore — jangan commit
- `.env.example` di-commit sebagai template — aman untuk di-share

## Lisensi

Bebas digunakan & dimodifikasi untuk event CTF, kelas, workshop, dll.
