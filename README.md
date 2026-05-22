# Poros Forensics Challenge Template

Template TCP server untuk challenge CTF kategori forensik berbasis Q&A. Peserta connect via `nc`, jawab pertanyaan secara berurutan, dan dapat FLAG kalau semua benar.

## Struktur

| File | Fungsi |
|------|--------|
| `server.py` | TCP server (threaded), rate limiter, idle timeout, structured logging |
| `qna.json` | Daftar pertanyaan + jawaban (mudah diedit tanpa nyentuh kode) |
| `Dockerfile` | Image runtime, jalan sebagai user non-root `ctf` |
| `docker-compose.yml` | Orkestrasi: port, env, resource limits |

## Quick Start

```bash
# 1. Siapkan config
cp .env.example .env
# edit .env: minimal ganti CTF_FLAG
# edit qna.json: ganti pertanyaan & jawaban

# 2. Build & run
docker compose up -d --build

# 3. Test
nc localhost 3636

# 4. Log
docker compose logs -f challenge
```

`.env` di-gitignore, jadi flag asli aman tidak ke-commit. `.env.example` ada di repo sebagai template.

## Environment Variables

### Network (atur di `docker-compose.yml` → `environment:`)

| Var | Default | Keterangan |
|-----|---------|------------|
| `CTF_HOST` | `0.0.0.0` | Bind address |
| `CTF_PORT` | `3636` | Bind port — karena `network_mode: host`, port ini langsung bind di host (no port mapping) |

### Challenge config (atur di `.env`)

| Var | Default | Keterangan |
|-----|---------|------------|
| `CTF_FLAG` | **required** | Flag yang dikirim kalau peserta solve. Server crash kalau tidak di-set. |
| `CTF_QNA_FILE` | `qna.json` | Path ke file QnA |
| `CTF_TIMEOUT` | *(empty)* | Idle timeout per recv (detik). Kosong = no timeout. |
| `CTF_RATE_LIMIT` | `10` | Max koneksi per IP dalam window |
| `CTF_RATE_WINDOW` | `60` | Window rate limiter (detik) |

## Format `qna.json`

Array of object, urutan dalam array = urutan pertanyaan ditampilkan:

```json
[
  {
    "num": 1,
    "question": "What's the victim's IP address?",
    "format": "xx.xx.xx.xx",
    "answer": "10.10.10.50"
  }
]
```

Semua field wajib. `num` harus unik. Validasi jalan saat startup — kalau ada yang salah, server crash dengan pesan jelas.

## Format Log

Satu baris per event, mudah di-grep/parse:

```
[2026-05-22 10:00:00.123] [10.0.0.1] CONNECT in_window=1
[2026-05-22 10:00:05.456] [10.0.0.1] WRONG q=3 total_wrong=1
[2026-05-22 10:00:05.500] [10.0.0.1] RATE_LIMITED in_window=10 hits=4
[2026-05-22 10:02:00.000] [10.0.0.2] SOLVED
```

Event yang dicatat: `CONNECT`, `WRONG`, `RATE_LIMITED`, `TIMEOUT`, `EXIT`, `DISCONNECT`, `SOLVED`.
**Isi jawaban tidak di-log** — yang dicatat hanya nomor soal & counter, supaya log tidak bocorin jawaban tapi tetap berguna untuk deteksi BF.

### Deteksi Brute Force

```bash
# Top IP berdasarkan jumlah WRONG
docker compose logs challenge | grep WRONG | awk '{print $3}' | sort | uniq -c | sort -rn | head

# IP yang sering kena rate limit
docker compose logs challenge | grep RATE_LIMITED | awk '{print $3}' | sort | uniq -c | sort -rn | head

# Audit semua aktivitas dari satu IP
docker compose logs challenge | grep '\[10.0.0.1\]'
```

## Run Tanpa Docker

```bash
export CTF_HOST=0.0.0.0 CTF_PORT=3636 CTF_FLAG="PorosCTF{test}"
python3 server.py
```

## Tuning Rate Limiter

Default `10 conn / 60s` cukup longgar untuk peserta legit yang salah jawab beberapa kali, tapi script BF simultan akan langsung kena throttle. Kalau challenge punya banyak pertanyaan dengan format ambigu (peserta wajar reconnect lebih sering), naikkan `CTF_RATE_LIMIT`. Kalau challenge pendek dan ingin proteksi lebih ketat, turunkan.
